"""
threat_intel.py
----------------
Motor de detección de amenazas al estilo de un IDS ligero (el mismo
espíritu que Suricata/Zeek dentro de Security Onion), pero operando
sobre los METADATOS que ya recolectan scanner.py, dns_logger.py y
flow_monitor.py -- nunca sobre el contenido de las comunicaciones.

Incluye dos tipos de detección:

1. Coincidencia contra listas de bloqueo (dominios/IPs conocidos como
   maliciosos). Se incluye una lista de EJEMPLO muy pequeña solo para
   que la función tenga algo con qué funcionar de inmediato; en un
   entorno real se reemplaza por un feed de threat intel de verdad
   (ver más abajo).

2. Heurísticas de comportamiento sobre los flujos de red ya guardados:
   - Escaneo de puertos: un mismo dispositivo tocando muchos puertos
     distintos de otro host en poco tiempo.
   - Beaconing: un dispositivo contactando la misma IP externa a
     intervalos muy regulares (patrón típico de malware con C2).
   - Volumen de salida inusual: un dispositivo enviando muchos más
     datos hacia afuera de lo normal para él.

CÓMO CONECTAR UN FEED DE THREAT INTEL REAL:
Reemplaza BLOCKLIST_DOMAINS / BLOCKLIST_IPS por datos cargados desde un
feed real, por ejemplo URLhaus de abuse.ch (gratuito):
    https://urlhaus.abuse.ch/downloads/text/
Basta con descargar la lista periódicamente (ej. con un cron) y cargarla
en estas mismas variables, o adaptarlas a lectura desde archivo/DB.
"""

import sqlite3
import datetime
import statistics

from scanner import DB_PATH

# ---------------------------------------------------------------------
# Lista de bloqueo de EJEMPLO. Sustituir por un feed real en producción.
# ---------------------------------------------------------------------
BLOCKLIST_DOMAINS = {
    "malware-traffic-analysis.net",   # dominio público usado en labs de análisis de malware
    "testsafebrowsing.appspot.com",   # dominio de prueba de Google Safe Browsing
}
BLOCKLIST_IPS = {
    "185.220.101.1",   # ejemplo ilustrativo (rango conocido de nodos de salida Tor)
}

PORT_SCAN_DISTINCT_PORTS_THRESHOLD = 15   # puertos distintos al mismo host
PORT_SCAN_WINDOW_MINUTES = 5
BEACON_MIN_OCCURRENCES = 6
BEACON_MAX_STDDEV_SECONDS = 5
HIGH_VOLUME_BYTES_THRESHOLD = 50_000_000  # 50 MB en la ventana analizada


def init_threat_table():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS threat_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            severity TEXT,
            category TEXT,
            src_ip TEXT,
            detail TEXT,
            timestamp TEXT
        )
    """)
    conn.commit()
    conn.close()


def _insert_alert(severity, category, src_ip, detail):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    now = datetime.datetime.now().isoformat(timespec="seconds")
    # Evita duplicar la misma alerta si ya se registró en los últimos 10 minutos
    ten_min_ago = (datetime.datetime.now() - datetime.timedelta(minutes=10)).isoformat(timespec="seconds")
    cur.execute("""
        SELECT id FROM threat_alerts
        WHERE category = ? AND src_ip = ? AND detail = ? AND timestamp >= ?
    """, (category, src_ip, detail, ten_min_ago))
    if cur.fetchone():
        conn.close()
        return False

    cur.execute("""
        INSERT INTO threat_alerts (severity, category, src_ip, detail, timestamp)
        VALUES (?, ?, ?, ?, ?)
    """, (severity, category, src_ip, detail, now))
    conn.commit()
    conn.close()
    return True


def check_blocklist(minutes=15):
    """Compara los dominios/IPs vistos recientemente (DNS + flujos) contra la blocklist."""
    init_threat_table()
    since = (datetime.datetime.now() - datetime.timedelta(minutes=minutes)).isoformat(timespec="seconds")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    found = []

    # DNS
    try:
        cur.execute("SELECT ip, domain, timestamp FROM dns_queries WHERE timestamp >= ?", (since,))
        for row in cur.fetchall():
            if row["domain"] in BLOCKLIST_DOMAINS:
                detail = f"Consulta DNS a dominio en lista de bloqueo: {row['domain']}"
                if _insert_alert("alta", "blocklist_dns", row["ip"], detail):
                    found.append({"src_ip": row["ip"], "detail": detail})
    except sqlite3.OperationalError:
        pass  # tabla dns_queries aún no existe

    # Flujos (IP destino y dominio SNI)
    try:
        cur.execute("SELECT src_ip, dst_ip, sni_domain, window_end FROM flows WHERE window_end >= ?", (since,))
        for row in cur.fetchall():
            if row["dst_ip"] in BLOCKLIST_IPS:
                detail = f"Conexión a IP en lista de bloqueo: {row['dst_ip']}"
                if _insert_alert("alta", "blocklist_ip", row["src_ip"], detail):
                    found.append({"src_ip": row["src_ip"], "detail": detail})
            if row["sni_domain"] and row["sni_domain"] in BLOCKLIST_DOMAINS:
                detail = f"Conexión HTTPS a dominio en lista de bloqueo: {row['sni_domain']}"
                if _insert_alert("alta", "blocklist_sni", row["src_ip"], detail):
                    found.append({"src_ip": row["src_ip"], "detail": detail})
    except sqlite3.OperationalError:
        pass  # tabla flows aún no existe

    conn.close()
    return found


def detect_port_scans(minutes=PORT_SCAN_WINDOW_MINUTES):
    """Un mismo origen tocando muchos puertos distintos de un mismo destino = posible escaneo."""
    init_threat_table()
    since = (datetime.datetime.now() - datetime.timedelta(minutes=minutes)).isoformat(timespec="seconds")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    found = []

    try:
        cur.execute("""
            SELECT src_ip, dst_ip, COUNT(DISTINCT dst_port) as distinct_ports
            FROM flows WHERE window_end >= ?
            GROUP BY src_ip, dst_ip
            HAVING distinct_ports >= ?
        """, (since, PORT_SCAN_DISTINCT_PORTS_THRESHOLD))
        for row in cur.fetchall():
            detail = (f"Posible escaneo de puertos: {row['src_ip']} tocó "
                      f"{row['distinct_ports']} puertos distintos de {row['dst_ip']} "
                      f"en los últimos {minutes} min")
            if _insert_alert("media", "port_scan", row["src_ip"], detail):
                found.append({"src_ip": row["src_ip"], "detail": detail})
    except sqlite3.OperationalError:
        pass

    conn.close()
    return found


def detect_beaconing(hours=6):
    """
    Beaconing: un dispositivo contactando la MISMA IP externa a intervalos
    muy regulares -- patrón típico de malware reportándose a su servidor
    de comando y control (C2).
    """
    init_threat_table()
    since = (datetime.datetime.now() - datetime.timedelta(hours=hours)).isoformat(timespec="seconds")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    found = []

    try:
        cur.execute("""
            SELECT src_ip, dst_ip, window_end FROM flows
            WHERE window_end >= ? ORDER BY src_ip, dst_ip, window_end
        """, (since,))
        rows = cur.fetchall()
    except sqlite3.OperationalError:
        conn.close()
        return found

    conn.close()

    # Agrupar por (src, dst) y medir regularidad de los intervalos
    groups = {}
    for row in rows:
        key = (row["src_ip"], row["dst_ip"])
        groups.setdefault(key, []).append(row["window_end"])

    for (src, dst), timestamps in groups.items():
        if len(timestamps) < BEACON_MIN_OCCURRENCES:
            continue
        parsed = sorted(datetime.datetime.fromisoformat(t) for t in timestamps)
        intervals = [(parsed[i + 1] - parsed[i]).total_seconds() for i in range(len(parsed) - 1)]
        if len(intervals) < 3:
            continue
        stddev = statistics.pstdev(intervals)
        avg = statistics.mean(intervals)
        if stddev <= BEACON_MAX_STDDEV_SECONDS and avg > 0:
            detail = (f"Posible beaconing: {src} contacta {dst} cada ~{avg:.0f}s "
                      f"de forma muy regular ({len(timestamps)} veces)")
            if _insert_alert("media", "beaconing", src, detail):
                found.append({"src_ip": src, "detail": detail})

    return found


def detect_high_volume(minutes=60):
    """Dispositivo moviendo un volumen de datos fuera de lo normal en la ventana analizada."""
    init_threat_table()
    since = (datetime.datetime.now() - datetime.timedelta(minutes=minutes)).isoformat(timespec="seconds")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    found = []

    try:
        cur.execute("""
            SELECT src_ip, SUM(bytes) as total_bytes FROM flows
            WHERE window_end >= ? GROUP BY src_ip
            HAVING total_bytes >= ?
        """, (since, HIGH_VOLUME_BYTES_THRESHOLD))
        for row in cur.fetchall():
            mb = row["total_bytes"] / 1_000_000
            detail = f"Volumen de datos inusual: {row['src_ip']} movió {mb:.1f} MB en {minutes} min"
            if _insert_alert("baja", "high_volume", row["src_ip"], detail):
                found.append({"src_ip": row["src_ip"], "detail": detail})
    except sqlite3.OperationalError:
        pass

    conn.close()
    return found


def run_all_detections():
    """Corre todas las detecciones y devuelve un resumen. Pensado para llamarse
    periódicamente (ej. cada vez que monitor.py hace un ciclo) o bajo demanda
    desde el botón "Ejecutar análisis" del dashboard."""
    results = {
        "blocklist": check_blocklist(),
        "port_scans": detect_port_scans(),
        "beaconing": detect_beaconing(),
        "high_volume": detect_high_volume(),
    }
    total = sum(len(v) for v in results.values())
    results["total_new_alerts"] = total
    return results


def get_recent_threat_alerts(limit=50):
    init_threat_table()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM threat_alerts ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

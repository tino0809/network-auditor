"""
flow_monitor.py
----------------
Monitor de flujos de red estilo NetFlow (el mismo enfoque de ntopng o
GlassWire): observa, para CADA dispositivo de la red, con quién habla,
por qué puerto/protocolo, y cuántos datos mueve -- agregado en ventanas
de tiempo. Incluye además el nombre de dominio visible en el "Server
Name Indication" (SNI) de conexiones HTTPS, que va en texto plano dentro
del handshake TLS incluso en tráfico cifrado (es el mismo dato que lee
cualquier firewall corporativo o proxy para filtrado por dominio).

Mismo alcance que dns_logger.py: son METADATOS de red de toda la red
(IP, puerto, protocolo, volumen, dominio) -- nunca contenido de las
comunicaciones. Este monitor jamás descifra TLS ni lee payloads de
aplicación.

Requiere scapy y permisos de administrador (sniff en modo promiscuo).
"""

import sqlite3
import datetime
import threading
import time

from scanner import DB_PATH

_sniff_thread = None
_flush_thread = None
_stop_event = threading.Event()
_status = {"running": False, "interface": None, "error": None}

_lock = threading.Lock()
_flows = {}  # (src, dst, sport, dport, proto) -> {"packets":, "bytes":, "sni":, "first":, "last":}

FLUSH_INTERVAL = 10  # segundos entre cada volcado a la base de datos


def init_flow_table():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS flows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            src_ip TEXT,
            dst_ip TEXT,
            src_port INTEGER,
            dst_port INTEGER,
            protocol TEXT,
            packets INTEGER,
            bytes INTEGER,
            sni_domain TEXT,
            window_start TEXT,
            window_end TEXT
        )
    """)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_flows_src ON flows(src_ip)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_flows_window ON flows(window_end)")
    conn.commit()
    conn.close()


def parse_tls_sni(payload):
    """
    Extrae el nombre de dominio (SNI) de un ClientHello de TLS, si el
    payload corresponde a uno. Parseo manual del formato TLS record +
    handshake -- sin dependencias extra. Devuelve None si el payload no
    es un ClientHello válido o no trae extensión SNI (no lanza excepción).

    Esto NO descifra nada: el ClientHello siempre viaja sin cifrar, es
    la primera parte del saludo TLS, y el nombre de dominio ahí es
    exactamente lo que el navegador quiere que el servidor sepa antes de
    negociar el cifrado (para elegir el certificado correcto).
    """
    try:
        if len(payload) < 6 or payload[0] != 0x16:  # 0x16 = Handshake
            return None
        if payload[5] != 0x01:  # 0x01 = ClientHello
            return None

        pos = 43  # tras content type(1)+version(2)+length(2)+hstype(1)+hslen(3)+clientver(2)+random(32)
        if pos >= len(payload):
            return None

        session_id_len = payload[pos]
        pos += 1 + session_id_len

        cipher_suites_len = int.from_bytes(payload[pos:pos + 2], "big")
        pos += 2 + cipher_suites_len

        compression_len = payload[pos]
        pos += 1 + compression_len

        if pos + 2 > len(payload):
            return None
        extensions_len = int.from_bytes(payload[pos:pos + 2], "big")
        pos += 2
        extensions_end = pos + extensions_len

        while pos + 4 <= extensions_end and pos + 4 <= len(payload):
            ext_type = int.from_bytes(payload[pos:pos + 2], "big")
            ext_len = int.from_bytes(payload[pos + 2:pos + 4], "big")
            ext_data_start = pos + 4

            if ext_type == 0x0000:  # server_name
                # server_name_list_length(2) + [type(1) + length(2) + name]
                sub = payload[ext_data_start:ext_data_start + ext_len]
                if len(sub) >= 5 and sub[2] == 0x00:  # 0x00 = host_name
                    name_len = int.from_bytes(sub[3:5], "big")
                    hostname = sub[5:5 + name_len]
                    return hostname.decode(errors="ignore")

            pos = ext_data_start + ext_len

        return None
    except Exception:
        return None


def _flow_key(src, dst, sport, dport, proto):
    return (src, dst, sport, dport, proto)


def _record_packet(pkt):
    from scapy.all import IP, TCP, UDP, Raw

    if not pkt.haslayer(IP):
        return

    ip_layer = pkt[IP]
    src, dst = ip_layer.src, ip_layer.dst
    length = len(pkt)
    sport = dport = 0
    proto = "OTHER"
    sni = None

    if pkt.haslayer(TCP):
        proto = "TCP"
        sport, dport = pkt[TCP].sport, pkt[TCP].dport
        if pkt.haslayer(Raw) and (dport == 443 or sport == 443):
            sni = parse_tls_sni(bytes(pkt[Raw].load))
    elif pkt.haslayer(UDP):
        proto = "UDP"
        sport, dport = pkt[UDP].sport, pkt[UDP].dport

    key = _flow_key(src, dst, sport, dport, proto)
    now = datetime.datetime.now().isoformat(timespec="seconds")

    with _lock:
        entry = _flows.get(key)
        if entry is None:
            _flows[key] = {
                "packets": 1, "bytes": length, "sni": sni,
                "first": now, "last": now,
            }
        else:
            entry["packets"] += 1
            entry["bytes"] += length
            entry["last"] = now
            if sni and not entry["sni"]:
                entry["sni"] = sni


def _flush_loop():
    while not _stop_event.is_set():
        time.sleep(FLUSH_INTERVAL)
        _flush_to_db()
    _flush_to_db()  # último volcado al detener


def _flush_to_db():
    with _lock:
        if not _flows:
            return
        snapshot = _flows.copy()
        _flows.clear()

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    for (src, dst, sport, dport, proto), data in snapshot.items():
        cur.execute("""
            INSERT INTO flows (src_ip, dst_ip, src_port, dst_port, protocol,
                                packets, bytes, sni_domain, window_start, window_end)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (src, dst, sport, dport, proto, data["packets"], data["bytes"],
              data["sni"], data["first"], data["last"]))
    conn.commit()
    conn.close()


def _sniff_loop(interface):
    try:
        from scapy.all import sniff
    except ImportError:
        _status["error"] = "scapy no está instalado. Corre: pip install scapy"
        _status["running"] = False
        return

    try:
        sniff(
            filter="ip",
            prn=_record_packet,
            iface=interface if interface else None,
            stop_filter=lambda p: _stop_event.is_set(),
            store=False,
        )
    except PermissionError:
        _status["error"] = "Permiso denegado. Corre la app con sudo."
    except Exception as e:
        _status["error"] = str(e)
    finally:
        _status["running"] = False


def start_flow_monitor(interface=None):
    global _sniff_thread, _flush_thread
    init_flow_table()

    if _status["running"]:
        return {"status": "already_running"}

    _stop_event.clear()
    _status["running"] = True
    _status["interface"] = interface
    _status["error"] = None

    _sniff_thread = threading.Thread(target=_sniff_loop, args=(interface,), daemon=True)
    _flush_thread = threading.Thread(target=_flush_loop, daemon=True)
    _sniff_thread.start()
    _flush_thread.start()
    return {"status": "started"}


def stop_flow_monitor():
    _stop_event.set()
    _status["running"] = False
    return {"status": "stopped"}


def get_status():
    return dict(_status)


def get_top_talkers(minutes=60, limit=15):
    """Dispositivos que más datos han movido en los últimos N minutos."""
    init_flow_table()
    since = (datetime.datetime.now() - datetime.timedelta(minutes=minutes)).isoformat(timespec="seconds")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("""
        SELECT src_ip, SUM(bytes) as total_bytes, SUM(packets) as total_packets,
               COUNT(DISTINCT dst_ip) as distinct_destinations
        FROM flows
        WHERE window_end >= ?
        GROUP BY src_ip
        ORDER BY total_bytes DESC
        LIMIT ?
    """, (since, limit))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_protocol_breakdown(minutes=60):
    init_flow_table()
    since = (datetime.datetime.now() - datetime.timedelta(minutes=minutes)).isoformat(timespec="seconds")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("""
        SELECT protocol, SUM(bytes) as total_bytes, COUNT(*) as flow_count
        FROM flows WHERE window_end >= ?
        GROUP BY protocol ORDER BY total_bytes DESC
    """, (since,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_recent_flows(limit=100, ip=None):
    init_flow_table()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    if ip:
        cur.execute("""
            SELECT * FROM flows WHERE src_ip = ? OR dst_ip = ?
            ORDER BY id DESC LIMIT ?
        """, (ip, ip, limit))
    else:
        cur.execute("SELECT * FROM flows ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

"""
scanner.py
----------
Motor de escaneo de red para la herramienta de auditoría doméstica.

Usa Nmap (a través de subprocess) para descubrir dispositivos activos
en la red local, y guarda el historial en una base de datos SQLite.

USO ÉTICO: esta herramienta está pensada para auditar redes de las que
el usuario es dueño o administrador (ej. tu propia red doméstica).
No debe usarse contra redes ajenas sin autorización explícita.
"""

import subprocess
import sqlite3
import re
import datetime
import sys

from validators import is_valid_network

DB_PATH = "devices.db"


def init_db():
    """Crea la base de datos y la tabla de dispositivos si no existen."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            mac TEXT PRIMARY KEY,
            ip TEXT,
            vendor TEXT,
            first_seen TEXT,
            last_seen TEXT,
            times_seen INTEGER DEFAULT 1,
            label TEXT DEFAULT ''
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac TEXT,
            ip TEXT,
            vendor TEXT,
            timestamp TEXT,
            message TEXT
        )
    """)
    conn.commit()
    conn.close()


def run_nmap_scan(network_range):
    """
    Ejecuta un escaneo de descubrimiento de hosts (ping scan) con Nmap
    sobre el rango de red indicado, ej: '192.168.0.0/24'.

    Requiere permisos de superusuario para poder leer las MAC addresses
    (sudo nmap -sn ...). Devuelve una lista de dicts: ip, mac, vendor.

    Valida network_range aquí también (defensa en profundidad, ver nota
    en validators.py): network_range llega hasta un argv de un proceso
    que corre con sudo, así que sin validar podría usarse para inyectar
    flags de nmap (incluyendo --script, que ejecuta código vía NSE).
    """
    if not is_valid_network(network_range):
        print(f"ERROR: rango de red inválido: {network_range!r}")
        return []

    try:
        result = subprocess.run(
            ["sudo", "nmap", "-sn", network_range],
            capture_output=True, text=True, timeout=120
        )
    except FileNotFoundError:
        # NUNCA sys.exit() aquí: esto corre dentro de un request de Flask/Gunicorn.
        # Matar el proceso completo por un nmap ausente tumbaría toda la app para
        # todos los usuarios, no solo esta petición.
        print("ERROR: nmap no está instalado o no se encuentra en el PATH.")
        return []
    except subprocess.TimeoutExpired:
        print("ADVERTENCIA: el escaneo tardó demasiado y fue cancelado.")
        return []

    return parse_nmap_output(result.stdout)


def parse_nmap_output(output):
    """Extrae IP, MAC y fabricante de la salida en texto de nmap -sn."""
    devices = []
    current_ip = None

    for line in output.splitlines():
        ip_match = re.search(r"Nmap scan report for (?:.*\()?(\d+\.\d+\.\d+\.\d+)\)?", line)
        if ip_match:
            current_ip = ip_match.group(1)
            continue

        mac_match = re.search(
            r"MAC Address:\s*([0-9A-Fa-f:]{17})\s*(?:\((.*)\))?", line
        )
        if mac_match and current_ip:
            mac = mac_match.group(1).upper()
            vendor = mac_match.group(2) or "Desconocido"
            devices.append({"ip": current_ip, "mac": mac, "vendor": vendor})
            current_ip = None

    return devices


def run_arp_scan():
    """
    Lee la tabla ARP del sistema (arp -a) como método de respaldo.

    Útil para detectar dispositivos como celulares que no responden al
    ping de Nmap cuando tienen la pantalla bloqueada, pero que sí tuvieron
    tráfico reciente en la red (por eso quedaron en la tabla ARP).

    Funciona en macOS y Linux. Devuelve la misma estructura que
    parse_nmap_output: lista de dicts con ip, mac, vendor.
    """
    try:
        result = subprocess.run(
            ["arp", "-a"], capture_output=True, text=True, timeout=15
        )
    except FileNotFoundError:
        return []

    devices = []
    # Formato típico: "? (192.168.0.102) at a1:b2:c3:d4:e5:f6 on en0 ifscope [ethernet]"
    pattern = re.compile(
        r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9A-Fa-f:]+)"
    )
    for line in result.stdout.splitlines():
        match = pattern.search(line)
        if not match:
            continue
        ip, mac = match.group(1), match.group(2)
        if mac == "(incomplete)" or ":" not in mac:
            continue
        # Normaliza la MAC a formato completo con ceros (macOS a veces
        # muestra "8:0:27:5a:87:bc" en vez de "08:00:27:5A:87:BC")
        mac_parts = mac.split(":")
        if len(mac_parts) != 6:
            continue
        mac_normalized = ":".join(p.zfill(2) for p in mac_parts).upper()
        devices.append({"ip": ip, "mac": mac_normalized, "vendor": "Desconocido"})

    return devices


def scan_network(network_range):
    """
    Escaneo combinado: primero Nmap (más detallado, incluye fabricante),
    luego se complementa con la tabla ARP (detecta dispositivos que Nmap
    se pudo haber saltado, como celulares con la pantalla bloqueada).

    Si un dispositivo aparece en ambos, se conserva la versión de Nmap
    (trae el fabricante). Si solo aparece en ARP, se agrega igual.
    """
    nmap_devices = run_nmap_scan(network_range)
    arp_devices = run_arp_scan()

    by_mac = {d["mac"]: d for d in nmap_devices}
    for d in arp_devices:
        if d["mac"] not in by_mac:
            by_mac[d["mac"]] = d

    return list(by_mac.values())


def update_database(devices):
    """
    Compara los dispositivos detectados contra la base de datos.
    Devuelve la lista de dispositivos NUEVOS (nunca antes vistos).
    """
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    now = datetime.datetime.now().isoformat(timespec="seconds")
    new_devices = []

    for dev in devices:
        cur.execute("SELECT mac FROM devices WHERE mac = ?", (dev["mac"],))
        row = cur.fetchone()

        if row is None:
            # Dispositivo nunca antes visto en esta red
            cur.execute("""
                INSERT INTO devices (mac, ip, vendor, first_seen, last_seen, times_seen)
                VALUES (?, ?, ?, ?, ?, 1)
            """, (dev["mac"], dev["ip"], dev["vendor"], now, now))
            new_devices.append(dev)

            alert_msg = f"Dispositivo nuevo detectado: {dev['vendor']} ({dev['ip']})"
            cur.execute("""
                INSERT INTO alerts (mac, ip, vendor, timestamp, message)
                VALUES (?, ?, ?, ?, ?)
            """, (dev["mac"], dev["ip"], dev["vendor"], now, alert_msg))
        else:
            # Dispositivo conocido: solo actualizamos IP y última vez visto
            cur.execute("""
                UPDATE devices
                SET ip = ?, last_seen = ?, times_seen = times_seen + 1
                WHERE mac = ?
            """, (dev["ip"], now, dev["mac"]))

    conn.commit()
    conn.close()
    return new_devices


def get_all_devices():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM devices ORDER BY last_seen DESC")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_recent_alerts(limit=20):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


if __name__ == "__main__":
    # Uso directo: python scanner.py 192.168.0.0/24
    init_db()
    network = sys.argv[1] if len(sys.argv) > 1 else "192.168.0.0/24"
    print(f"Escaneando {network} ...")
    found = run_nmap_scan(network)
    print(f"Dispositivos detectados: {len(found)}")
    nuevos = update_database(found)
    if nuevos:
        print(f"\n⚠ {len(nuevos)} dispositivo(s) NUEVO(S):")
        for d in nuevos:
            print(f"  - {d['ip']}  {d['mac']}  ({d['vendor']})")
    else:
        print("No hay dispositivos nuevos.")

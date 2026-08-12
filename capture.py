"""
capture.py
----------
Captura de paquetes completa (estilo Wireshark) usando tcpdump, LIMITADA
SIEMPRE a un dispositivo específico (filtro `host <ip>`), y disparada
explícitamente por el analista desde el dashboard.

Diseño deliberado: este módulo nunca captura tráfico de "toda la red" de
forma pasiva o automática. Cada sesión de captura requiere indicar la IP
exacta de un dispositivo, y queda registrada con hora de inicio/fin en la
base de datos, para dejar rastro auditable de cuándo y sobre qué equipo se
activó una captura -- igual que un playbook real de SOC exige justificar
y loguear cada captura de tráfico.

El archivo resultante es un .pcap estándar, abrible directamente en
Wireshark para análisis profundo (protocolos, streams TCP, etc.).
"""

import subprocess
import os
import sqlite3
import datetime
import signal

from scanner import DB_PATH
from validators import is_valid_ip, is_valid_interface

CAPTURE_DIR = "captures"
_active_processes = {}  # ip -> {"proc": Popen, "filename": str}


def init_capture_table():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS capture_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            filename TEXT,
            start_time TEXT,
            end_time TEXT,
            status TEXT
        )
    """)
    conn.commit()
    conn.close()


def start_capture(ip, interface="en0"):
    """
    Inicia una captura tcpdump filtrada por host=ip.
    Requiere que el analista haya elegido explícitamente este dispositivo.

    Valida ip/interface aquí también (no solo en app.py) -- defensa en
    profundidad: si algún día se llama a esta función desde otro lugar
    (un script, otro endpoint), sigue protegida contra inyección de
    argumentos al subprocess y contra path traversal en el nombre del
    archivo de salida.
    """
    if not ip:
        return {"error": "Falta indicar la IP del dispositivo a capturar."}
    if not is_valid_ip(ip):
        return {"error": "IP de dispositivo inválida."}
    if not is_valid_interface(interface):
        return {"error": "Nombre de interfaz inválido."}

    os.makedirs(CAPTURE_DIR, exist_ok=True)
    init_capture_table()

    if ip in _active_processes:
        return {"error": f"Ya hay una captura activa para {ip}."}

    now = datetime.datetime.now()
    safe_ip = ip.replace(".", "-")
    filename = f"{safe_ip}_{now.strftime('%Y%m%d_%H%M%S')}.pcap"
    filepath = os.path.join(CAPTURE_DIR, filename)

    cmd = ["sudo", "tcpdump", "-i", interface, "host", ip, "-w", filepath]

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    except FileNotFoundError:
        return {"error": "tcpdump no está instalado en este sistema."}

    _active_processes[ip] = {"proc": proc, "filename": filename}

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO capture_sessions (ip, filename, start_time, status)
        VALUES (?, ?, ?, 'running')
    """, (ip, filename, now.isoformat(timespec="seconds")))
    conn.commit()
    session_id = cur.lastrowid
    conn.close()

    return {"session_id": session_id, "filename": filename, "status": "running"}


def stop_capture(ip):
    entry = _active_processes.get(ip)
    if not entry:
        return {"error": f"No hay captura activa para {ip}."}

    try:
        entry["proc"].send_signal(signal.SIGTERM)
        entry["proc"].wait(timeout=10)
    except Exception:
        entry["proc"].kill()
    finally:
        del _active_processes[ip]

    now = datetime.datetime.now().isoformat(timespec="seconds")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        UPDATE capture_sessions SET end_time = ?, status = 'completed'
        WHERE ip = ? AND filename = ? AND status = 'running'
    """, (now, ip, entry["filename"]))
    conn.commit()
    conn.close()

    return {"filename": entry["filename"], "status": "completed"}


def get_active_ips():
    return list(_active_processes.keys())


def list_captures():
    init_capture_table()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM capture_sessions ORDER BY id DESC")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()

    active_ips = get_active_ips()
    for r in rows:
        r["is_active"] = r["ip"] in active_ips
        # Tamaño del archivo, si ya existe
        filepath = os.path.join(CAPTURE_DIR, r["filename"])
        r["size_kb"] = round(os.path.getsize(filepath) / 1024, 1) if os.path.exists(filepath) else 0

    return rows

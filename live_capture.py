"""
live_capture.py
----------------
Conexión EN VIVO con Wireshark (live/remote capture), sin archivo
intermedio: se crea una tubería con nombre (FIFO) del sistema, tcpdump
escribe el tráfico de un dispositivo específico directamente ahí, y
Wireshark se conecta a esa tubería como si fuera una interfaz de captura
más. Es el mismo mecanismo estándar que usan analistas de red para live
capture remoto (equivalente a `tcpdump -w - | wireshark -k -i -`).

Mismo alcance ético que capture.py:
- SIEMPRE limitado a un dispositivo específico (`host <ip>`).
- Se activa explícitamente desde el dashboard, nunca de forma pasiva.
- Cada sesión queda registrada (IP, interfaz, hora de inicio) mientras
  está activa, visible en el panel de sesiones en vivo.

Requiere tcpdump instalado y permisos de administrador (sudo), y que
Wireshark esté instalado en la misma máquina donde corre este servidor
(o accesible por red si se copia la tubería a través de SSH -- ver
README para el caso de un Wireshark en otra máquina).
"""

import subprocess
import os
import datetime
import signal

from validators import is_valid_ip, is_valid_interface

LIVE_DIR = "live_captures"
_active_sessions = {}  # ip -> {"proc":, "fifo_path":, "start_time":, "interface":}


def _fifo_path(ip):
    safe_ip = ip.replace(".", "-")
    return os.path.join(LIVE_DIR, f"{safe_ip}.fifo")


def start_live_session(ip, interface="en0"):
    """
    Crea la tubería FIFO y lanza tcpdump escribiendo en ella, filtrado
    al dispositivo indicado. tcpdump se queda esperando a que algo (en
    este caso Wireshark) abra la tubería para leer -- es el
    comportamiento normal y esperado de una FIFO, no un error.

    Valida ip/interface aquí también (defensa en profundidad, ver nota
    equivalente en capture.py): sin esto, un ip como "../../tmp/x" no
    quedaría sanitizado por el .replace(".", "-") de _fifo_path (que
    solo toca puntos, no barras) y permitiría crear la FIFO fuera de
    LIVE_DIR.
    """
    if not ip:
        return {"error": "Falta indicar la IP del dispositivo."}
    if not is_valid_ip(ip):
        return {"error": "IP de dispositivo inválida."}
    if not is_valid_interface(interface):
        return {"error": "Nombre de interfaz inválido."}

    if ip in _active_sessions:
        existing = _active_sessions[ip]
        abs_path = os.path.abspath(existing["fifo_path"])
        return {
            "status": "already_running",
            "ip": ip,
            "fifo_path": abs_path,
            "wireshark_command": f'wireshark -k -i "{abs_path}"',
        }

    os.makedirs(LIVE_DIR, exist_ok=True)
    fifo_path = _fifo_path(ip)

    # Limpia una tubería vieja si quedó de una sesión anterior mal cerrada
    if os.path.exists(fifo_path):
        try:
            os.remove(fifo_path)
        except OSError:
            pass
    os.mkfifo(fifo_path)

    cmd = ["sudo", "tcpdump", "-i", interface, "host", ip, "-U", "-w", fifo_path]

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    except FileNotFoundError:
        os.remove(fifo_path)
        return {"error": "tcpdump no está instalado en este sistema."}

    now = datetime.datetime.now().isoformat(timespec="seconds")
    _active_sessions[ip] = {
        "proc": proc,
        "fifo_path": fifo_path,
        "start_time": now,
        "interface": interface,
    }

    abs_path = os.path.abspath(fifo_path)
    return {
        "status": "waiting_for_wireshark",
        "ip": ip,
        "fifo_path": abs_path,
        "wireshark_command": f'wireshark -k -i "{abs_path}"',
        "note": ("Ejecuta ese comando en tu terminal (fuera de este servidor). "
                 "Wireshark se abrirá y empezará a mostrar el tráfico de este "
                 "dispositivo en tiempo real, igual que con cualquier otra interfaz."),
    }


def stop_live_session(ip):
    entry = _active_sessions.get(ip)
    if not entry:
        return {"error": f"No hay sesión en vivo activa para {ip}."}

    try:
        entry["proc"].send_signal(signal.SIGTERM)
        entry["proc"].wait(timeout=5)
    except Exception:
        entry["proc"].kill()

    fifo_path = entry["fifo_path"]
    if os.path.exists(fifo_path):
        try:
            os.remove(fifo_path)
        except OSError:
            pass

    del _active_sessions[ip]
    return {"status": "stopped", "ip": ip}


def list_live_sessions():
    result = []
    for ip, entry in _active_sessions.items():
        abs_path = os.path.abspath(entry["fifo_path"])
        result.append({
            "ip": ip,
            "fifo_path": abs_path,
            "wireshark_command": f'wireshark -k -i "{abs_path}"',
            "start_time": entry["start_time"],
            "interface": entry["interface"],
        })
    return result


def get_active_ips():
    return list(_active_sessions.keys())

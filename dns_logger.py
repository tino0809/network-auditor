"""
dns_logger.py
-------------
Visibilidad de tráfico DNS a nivel de red: registra qué DOMINIO consulta
cada dispositivo (IP origen) y cuándo. Es visibilidad de METADATOS, igual
a lo que muestra cualquier firewall/NGFW o sensor de un SOC (Zeek, Suricata,
Pi-hole, etc.) — nunca abre ni descifra el contenido de las comunicaciones.

Requiere permisos de administrador para poner la interfaz en modo
promiscuo (se corre normalmente con `sudo python3 app.py`).

Este monitor SÍ ve el tráfico de toda la red, porque las consultas DNS
son, por naturaleza, metadatos de red (qué dominio se resolvió), no el
contenido de una conversación. Es el mismo nivel de visibilidad que tiene
cualquier router o proveedor de internet por diseño.
"""

import sqlite3
import datetime
import threading

from scanner import DB_PATH

_sniff_thread = None
_stop_event = threading.Event()
_status = {"running": False, "interface": None, "error": None}


def init_dns_table():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS dns_queries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            domain TEXT,
            timestamp TEXT
        )
    """)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_dns_ip ON dns_queries(ip)")
    conn.commit()
    conn.close()


def _log_query(ip, domain):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    now = datetime.datetime.now().isoformat(timespec="seconds")
    cur.execute(
        "INSERT INTO dns_queries (ip, domain, timestamp) VALUES (?, ?, ?)",
        (ip, domain, now)
    )
    conn.commit()
    conn.close()


def _sniff_loop(interface):
    try:
        from scapy.all import sniff, DNS, DNSQR, IP
    except ImportError:
        _status["error"] = "scapy no está instalado. Corre: pip install scapy"
        _status["running"] = False
        return

    def handle(pkt):
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
            try:
                domain = pkt[DNSQR].qname.decode().rstrip(".")
                src_ip = pkt[IP].src
                _log_query(src_ip, domain)
            except Exception:
                pass

    try:
        sniff(
            filter="udp port 53",
            prn=handle,
            iface=interface if interface else None,
            stop_filter=lambda p: _stop_event.is_set(),
            store=False,
        )
    except PermissionError:
        _status["error"] = "Permiso denegado. Corre la app con sudo para poder capturar DNS."
    except Exception as e:
        _status["error"] = str(e)
    finally:
        _status["running"] = False


def start_dns_monitor(interface=None):
    """Inicia la captura de DNS en un hilo aparte."""
    global _sniff_thread
    init_dns_table()

    if _status["running"]:
        return {"status": "already_running"}

    _stop_event.clear()
    _status["running"] = True
    _status["interface"] = interface
    _status["error"] = None

    _sniff_thread = threading.Thread(target=_sniff_loop, args=(interface,), daemon=True)
    _sniff_thread.start()
    return {"status": "started"}


def stop_dns_monitor():
    _stop_event.set()
    _status["running"] = False
    return {"status": "stopped"}


def get_status():
    return dict(_status)


def get_recent_dns(limit=150, ip=None):
    init_dns_table()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    if ip:
        cur.execute(
            "SELECT * FROM dns_queries WHERE ip = ? ORDER BY id DESC LIMIT ?",
            (ip, limit)
        )
    else:
        cur.execute("SELECT * FROM dns_queries ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_domain_summary(ip=None, limit=25):
    """Top dominios más consultados (útil para triage rápido tipo SOC)."""
    init_dns_table()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    if ip:
        cur.execute("""
            SELECT domain, COUNT(*) as count, MAX(timestamp) as last_seen
            FROM dns_queries WHERE ip = ?
            GROUP BY domain ORDER BY count DESC LIMIT ?
        """, (ip, limit))
    else:
        cur.execute("""
            SELECT domain, COUNT(*) as count, MAX(timestamp) as last_seen
            FROM dns_queries
            GROUP BY domain ORDER BY count DESC LIMIT ?
        """, (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

"""
audit.py
--------
Log de auditoría de acciones: qué se hizo, desde qué IP, y cuándo.

Con un solo usuario admin (compartido entre el equipo, ver auth.py), la
trazabilidad no viene de "usuario A vs usuario B" sino de "qué se hizo y
desde dónde" -- suficiente para responder la pregunta que de verdad
importa en una auditoría: "¿quién disparó esta captura / este escaneo /
esta descarga, y cuándo?". Si en el futuro se vuelve necesario saber
también QUIÉN de las varias personas que comparten la cuenta lo hizo,
la vía más simple es que cada quien anote su nombre en AUTH_USERNAME de
su propia sesión SSH/VPN -- no cambia el diseño de este archivo.
"""

import sqlite3
import datetime

from scanner import DB_PATH


def init_audit_table():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            ip TEXT,
            action TEXT,
            detail TEXT
        )
    """)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)")
    conn.commit()
    conn.close()


def log_action(action, detail="", client_ip=None):
    init_audit_table()
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    now = datetime.datetime.now().isoformat(timespec="seconds")
    cur.execute(
        "INSERT INTO audit_log (timestamp, ip, action, detail) VALUES (?, ?, ?, ?)",
        (now, client_ip or "desconocida", action, detail),
    )
    conn.commit()
    conn.close()


def get_recent_audit_log(limit=100):
    init_audit_table()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

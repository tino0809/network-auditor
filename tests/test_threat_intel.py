"""
Tests de threat_intel.py -- cada heurística de detección probada con el
patrón que debe disparar, y un caso de control con tráfico normal que
NO debe generar ninguna alerta (lo más importante: que no haya ruido).
"""

import sqlite3
import datetime

from scanner import DB_PATH, init_db
from flow_monitor import init_flow_table
from dns_logger import init_dns_table
from threat_intel import (
    init_threat_table, check_blocklist, detect_port_scans,
    detect_beaconing, detect_high_volume, get_recent_threat_alerts,
    BLOCKLIST_DOMAINS,
)


def _setup():
    init_db()
    init_flow_table()
    init_dns_table()
    init_threat_table()


def _insert_flow(src, dst, sport, dport, proto, packets, byte_count, sni=None, when=None):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    ts = (when or datetime.datetime.now()).isoformat(timespec="seconds")
    cur.execute("""
        INSERT INTO flows (src_ip, dst_ip, src_port, dst_port, protocol,
                            packets, bytes, sni_domain, window_start, window_end)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (src, dst, sport, dport, proto, packets, byte_count, sni, ts, ts))
    conn.commit()
    conn.close()


def _insert_dns(ip, domain, when=None):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    ts = (when or datetime.datetime.now()).isoformat(timespec="seconds")
    cur.execute("INSERT INTO dns_queries (ip, domain, timestamp) VALUES (?, ?, ?)", (ip, domain, ts))
    conn.commit()
    conn.close()


def test_port_scan_detected():
    _setup()
    for port in range(20, 40):  # 20 puertos distintos, por encima del umbral
        _insert_flow("192.168.0.200", "192.168.0.105", 50000 + port, port, "TCP", 1, 60)

    findings = detect_port_scans()
    assert len(findings) == 1
    assert findings[0]["src_ip"] == "192.168.0.200"


def test_port_scan_not_triggered_by_normal_traffic():
    _setup()
    # Un dispositivo normal hablando con 3 puertos distintos -- muy por
    # debajo del umbral, no debe disparar nada.
    for port in [80, 443, 22]:
        _insert_flow("192.168.0.101", "93.184.216.34", 52000 + port, port, "TCP", 10, 5000)

    assert detect_port_scans() == []


def test_beaconing_detected_on_regular_interval():
    _setup()
    base = datetime.datetime.now() - datetime.timedelta(minutes=5)
    for i in range(8):
        _insert_flow(
            "192.168.0.102", "1.2.3.4", 51500, 443, "TCP", 3, 500,
            when=base + datetime.timedelta(seconds=30 * i),
        )

    findings = detect_beaconing()
    assert len(findings) == 1
    assert findings[0]["src_ip"] == "192.168.0.102"


def test_beaconing_not_triggered_by_irregular_traffic():
    _setup()
    # Mismos dos hosts, pero intervalos muy irregulares -- no es beaconing.
    base = datetime.datetime.now() - datetime.timedelta(hours=1)
    offsets = [0, 5, 47, 48, 200, 900, 901]  # segundos, nada regular
    for off in offsets:
        _insert_flow("192.168.0.103", "5.6.7.8", 51500, 443, "TCP", 3, 500,
                      when=base + datetime.timedelta(seconds=off))

    assert detect_beaconing() == []


def test_high_volume_detected():
    _setup()
    _insert_flow("192.168.0.100", "203.0.113.5", 51600, 443, "TCP", 5000, 80_000_000, "files.example.com")

    findings = detect_high_volume()
    assert len(findings) == 1
    assert findings[0]["src_ip"] == "192.168.0.100"


def test_high_volume_not_triggered_by_normal_traffic():
    _setup()
    _insert_flow("192.168.0.101", "93.184.216.34", 52000, 443, "TCP", 10, 5000)
    assert detect_high_volume() == []


def test_blocklist_detects_known_bad_domain():
    _setup()
    bad_domain = next(iter(BLOCKLIST_DOMAINS))
    _insert_dns("192.168.0.107", bad_domain)

    findings = check_blocklist()
    assert len(findings) == 1
    assert findings[0]["src_ip"] == "192.168.0.107"


def test_blocklist_ignores_normal_domain():
    _setup()
    _insert_dns("192.168.0.107", "normal-site.com")
    assert check_blocklist() == []


def test_detections_do_not_duplicate_alerts_on_rerun():
    _setup()
    for port in range(20, 40):
        _insert_flow("192.168.0.200", "192.168.0.105", 50000 + port, port, "TCP", 1, 60)

    detect_port_scans()
    before = len(get_recent_threat_alerts())
    detect_port_scans()  # mismos datos, corrido de nuevo
    after = len(get_recent_threat_alerts())

    assert before == after  # no debe duplicar la alerta

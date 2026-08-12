"""
Tests de flow_monitor.py -- el parser de SNI (extraído del handshake TLS
en texto plano, sin descifrar nada) y las consultas de agregación de
NetFlow (top talkers, desglose por protocolo).
"""

import struct
import sqlite3
import datetime

from scanner import DB_PATH
from flow_monitor import (
    parse_tls_sni, init_flow_table, get_top_talkers,
    get_protocol_breakdown, get_recent_flows,
)


def _build_client_hello(hostname):
    """Construye un ClientHello TLS real, byte a byte, con SNI incluido."""
    hostname_b = hostname.encode()
    sni_entry = bytes([0x00]) + struct.pack(">H", len(hostname_b)) + hostname_b
    sni_list = struct.pack(">H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack(">H", 0x0000) + struct.pack(">H", len(sni_list)) + sni_list

    extensions = ext_sni
    extensions_len = struct.pack(">H", len(extensions))

    client_version = b"\x03\x03"
    random_bytes = b"\x00" * 32
    session_id_len = bytes([0])
    cipher_suites = b"\x00\x2f"
    cipher_suites_len = struct.pack(">H", len(cipher_suites))
    compression = bytes([0x00])
    compression_len = bytes([1])

    handshake_body = (client_version + random_bytes + session_id_len +
                       cipher_suites_len + cipher_suites +
                       compression_len + compression +
                       extensions_len + extensions)
    handshake_len = struct.pack(">I", len(handshake_body))[1:]
    handshake = bytes([0x01]) + handshake_len + handshake_body

    record_len = struct.pack(">H", len(handshake))
    return bytes([0x16]) + b"\x03\x01" + record_len + handshake


def test_parse_tls_sni_extracts_short_domain():
    assert parse_tls_sni(_build_client_hello("example.com")) == "example.com"


def test_parse_tls_sni_extracts_longer_domain():
    assert parse_tls_sni(_build_client_hello("api.instagram.com")) == "api.instagram.com"


def test_parse_tls_sni_non_tls_payload_returns_none():
    assert parse_tls_sni(b"GET / HTTP/1.1\r\n") is None


def test_parse_tls_sni_short_garbage_does_not_crash():
    assert parse_tls_sni(b"\x16\x03") is None
    assert parse_tls_sni(b"") is None


def _insert_flow(src, dst, sport, dport, proto, packets, byte_count, sni=None):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    now = datetime.datetime.now().isoformat(timespec="seconds")
    cur.execute("""
        INSERT INTO flows (src_ip, dst_ip, src_port, dst_port, protocol,
                            packets, bytes, sni_domain, window_start, window_end)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (src, dst, sport, dport, proto, packets, byte_count, sni, now, now))
    conn.commit()
    conn.close()


def test_top_talkers_orders_by_volume():
    init_flow_table()
    _insert_flow("192.168.0.100", "1.2.3.4", 51000, 443, "TCP", 100, 900_000, "google.com")
    _insert_flow("192.168.0.102", "5.6.7.8", 51001, 443, "TCP", 10, 5_000, "example.com")

    talkers = get_top_talkers()
    assert talkers[0]["src_ip"] == "192.168.0.100"  # el que más bytes movió, primero
    assert talkers[0]["total_bytes"] == 900_000
    assert talkers[1]["src_ip"] == "192.168.0.102"


def test_protocol_breakdown_groups_correctly():
    init_flow_table()
    _insert_flow("192.168.0.100", "1.2.3.4", 51000, 443, "TCP", 10, 1000)
    _insert_flow("192.168.0.100", "1.2.3.5", 51001, 443, "TCP", 10, 2000)
    _insert_flow("192.168.0.105", "192.168.0.1", 51010, 53, "UDP", 2, 300)

    breakdown = {row["protocol"]: row for row in get_protocol_breakdown()}
    assert breakdown["TCP"]["total_bytes"] == 3000
    assert breakdown["TCP"]["flow_count"] == 2
    assert breakdown["UDP"]["total_bytes"] == 300


def test_recent_flows_filters_by_ip():
    init_flow_table()
    _insert_flow("192.168.0.102", "1.2.3.4", 51000, 443, "TCP", 5, 500, "a.com")
    _insert_flow("192.168.0.105", "1.2.3.4", 51001, 443, "TCP", 5, 500, "b.com")

    flows = get_recent_flows(ip="192.168.0.102")
    assert len(flows) == 1
    assert flows[0]["sni_domain"] == "a.com"

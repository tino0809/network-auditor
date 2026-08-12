"""
Tests de scanner.py -- parseo de la salida de nmap/arp, y la lógica que
decide si un dispositivo es "nuevo" (dispara alerta) o ya conocido.
"""

from scanner import (
    init_db, parse_nmap_output, update_database, get_all_devices,
    get_recent_alerts,
)


def test_parse_nmap_output_extracts_ip_mac_vendor():
    sample = """Starting Nmap 7.991
Nmap scan report for 192.168.0.1
Host is up (0.010s latency).
MAC Address: A0:FF:0C:40:C7:80 (Hangzhou Hikvision Digital Technology)
Nmap scan report for 192.168.0.105
Host is up.
MAC Address: 08:00:27:5A:87:BC (Oracle VirtualBox virtual NIC)
Nmap done: 256 IP addresses (2 hosts up) scanned in 3.96 seconds
"""
    devices = parse_nmap_output(sample)
    assert len(devices) == 2
    assert devices[0] == {
        "ip": "192.168.0.1", "mac": "A0:FF:0C:40:C7:80",
        "vendor": "Hangzhou Hikvision Digital Technology",
    }
    assert devices[1]["ip"] == "192.168.0.105"


def test_parse_nmap_output_empty_input():
    assert parse_nmap_output("") == []


def test_parse_nmap_output_no_devices_up():
    sample = "Nmap done: 256 IP addresses (0 hosts up) scanned in 1.2 seconds\n"
    assert parse_nmap_output(sample) == []


def test_update_database_detects_new_device():
    init_db()
    devices = [{"ip": "192.168.0.1", "mac": "AA:BB:CC:DD:EE:FF", "vendor": "Test Vendor"}]
    new_devices = update_database(devices)
    assert len(new_devices) == 1
    assert new_devices[0]["mac"] == "AA:BB:CC:DD:EE:FF"

    all_devices = get_all_devices()
    assert len(all_devices) == 1

    alerts = get_recent_alerts()
    assert len(alerts) == 1


def test_update_database_does_not_reflag_known_device():
    init_db()
    devices = [{"ip": "192.168.0.1", "mac": "AA:BB:CC:DD:EE:FF", "vendor": "Test Vendor"}]

    first_pass = update_database(devices)
    assert len(first_pass) == 1

    second_pass = update_database(devices)  # mismo dispositivo, segunda vez
    assert len(second_pass) == 0  # ya no es "nuevo"

    assert len(get_all_devices()) == 1  # sigue habiendo solo 1 registro
    assert len(get_recent_alerts()) == 1  # solo 1 alerta total, no duplicada


def test_update_database_detects_only_the_truly_new_one():
    init_db()
    update_database([{"ip": "192.168.0.1", "mac": "AA:BB:CC:DD:EE:01", "vendor": "A"}])

    second_scan = [
        {"ip": "192.168.0.1", "mac": "AA:BB:CC:DD:EE:01", "vendor": "A"},  # ya conocido
        {"ip": "192.168.0.2", "mac": "AA:BB:CC:DD:EE:02", "vendor": "B"},  # nuevo
    ]
    new_devices = update_database(second_scan)
    assert len(new_devices) == 1
    assert new_devices[0]["mac"] == "AA:BB:CC:DD:EE:02"

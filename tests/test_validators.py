"""
Tests de validators.py -- la primera línea de defensa contra inyección
de argumentos a subprocess (nmap/tcpdump con sudo) y path traversal.
"""

import pytest
from validators import is_valid_ip, is_valid_network, is_valid_interface, is_valid_dataset_name


@pytest.mark.parametrize("value", [
    "192.168.0.0/24",
    "192.168.0.1",
    "10.0.0.0/8",
    "2001:db8::/32",
])
def test_valid_networks_accepted(value):
    assert is_valid_network(value) is True


@pytest.mark.parametrize("payload", [
    "--script=/tmp/evil.nse",
    "192.168.0.0/24 --script vuln",
    "-oG /etc/cron.d/evil",
    "; rm -rf /",
    "$(whoami)",
    "",
    None,
])
def test_malicious_network_rejected(payload):
    assert is_valid_network(payload) is False


@pytest.mark.parametrize("value", ["192.168.0.102", "10.0.0.1", "::1"])
def test_valid_ip_accepted(value):
    assert is_valid_ip(value) is True


@pytest.mark.parametrize("payload", [
    "../../etc/passwd",
    "../../../tmp/evil",
    "192.168.0.1; ls",
    "192.168.0.1/24",  # una IP suelta, no un CIDR -- no válida como IP
    "",
    None,
])
def test_malicious_ip_rejected(payload):
    assert is_valid_ip(payload) is False


@pytest.mark.parametrize("value", ["en0", "eth0", "wlan0", "docker0"])
def test_valid_interface_accepted(value):
    assert is_valid_interface(value) is True


@pytest.mark.parametrize("payload", [
    "en0; rm -rf /",
    "--script=evil",
    "en0 --extra-flag",
    "a" * 50,  # demasiado largo
    "",
    None,
])
def test_malicious_interface_rejected(payload):
    assert is_valid_interface(payload) is False


@pytest.mark.parametrize("value", ["devices", "alerts", "threats", "dns", "top_talkers"])
def test_valid_dataset_names_accepted(value):
    assert is_valid_dataset_name(value) is True


@pytest.mark.parametrize("payload", [
    "../../../etc/passwd",
    "devices.py",
    "DEVICES",
    "",
    None,
])
def test_malicious_dataset_name_rejected(payload):
    assert is_valid_dataset_name(payload) is False

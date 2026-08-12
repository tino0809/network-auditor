"""
validators.py
--------------
Validación centralizada de cualquier valor que vaya a parar a un
subprocess (nmap, tcpdump) o a una ruta de archivo. Se usa en el punto
de entrada (app.py) Y de nuevo dentro de cada módulo (defensa en
profundidad) -- si en el futuro algo llama a estas funciones fuera de
Flask (ej. un script propio), sigue protegido igual.

Por qué esto importa: nmap con --script puede ejecutar código (motor
NSE), y este proceso corre con sudo. Un campo "network" o "ip" sin
validar, tomado directo del cliente, es una vía de inyección de
argumentos que termina en ejecución de código como root.
"""

import ipaddress
import re

_INTERFACE_RE = re.compile(r"^[a-zA-Z0-9_.]{1,15}$")


def is_valid_ip(value):
    """True si value es una dirección IPv4/IPv6 válida, nada más."""
    if not value or not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_valid_network(value):
    """True si value es una IP suelta o un rango CIDR válido (ej. 192.168.0.0/24)."""
    if not value or not isinstance(value, str):
        return False
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def is_valid_interface(value):
    """
    Nombres de interfaz de red reales (en0, eth0, wlan0, ...) son cortos
    y alfanuméricos. Cualquier otra cosa se rechaza -- nunca debe llegar
    a un argv de subprocess sin pasar por aquí.
    """
    if not value or not isinstance(value, str):
        return False
    return bool(_INTERFACE_RE.match(value))


def is_valid_dataset_name(value):
    """Nombres de dataset de reportes: solo minúsculas/guion bajo."""
    if not value or not isinstance(value, str):
        return False
    return bool(re.match(r"^[a-z_]{1,40}$", value))

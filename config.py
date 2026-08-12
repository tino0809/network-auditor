"""
config.py
---------
Configuración centralizada por variables de entorno. Sigue el patrón
estándar de 12-factor app: nada de secretos hardcodeados, todo viene de
variables de entorno (o un archivo .env local para desarrollo).
"""

import os
import secrets

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # python-dotenv es opcional; en producción las variables ya vienen del entorno


class Config:
    # Si no hay FLASK_SECRET_KEY configurada, se genera una aleatoria al
    # arrancar -- funciona, pero invalida sesiones activas en cada reinicio.
    # En producción real, siempre define una fija por variable de entorno.
    SECRET_KEY = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

    ENV = os.environ.get("FLASK_ENV", "production")
    IS_PRODUCTION = ENV == "production"

    # 127.0.0.1 por defecto -- más seguro, sobre todo combinado con el
    # debugger de Werkzeug activo en modo development. Para exponerlo a
    # otras máquinas de la LAN (uso normal en Docker/producción), se
    # define HOST=0.0.0.0 explícitamente por variable de entorno.
    HOST = os.environ.get("HOST", "127.0.0.1")
    PORT = int(os.environ.get("PORT", 5000))

    DEFAULT_NETWORK_RANGE = os.environ.get("DEFAULT_NETWORK_RANGE", "192.168.0.0/24")
    DEFAULT_INTERFACE = os.environ.get("DEFAULT_INTERFACE", "en0")

    # Flags de cookie de sesión. SESSION_COOKIE_SECURE debe ser True en
    # cualquier despliegue real detrás de HTTPS (ver README, sección de
    # despliegue) -- se deja en False por defecto para no romper pruebas
    # locales por HTTP sin TLS.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"

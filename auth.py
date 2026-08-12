"""
auth.py
-------
Autenticación del dashboard. Diseño deliberadamente simple: esta
herramienta es para el equipo que la despliega (un SOC, un equipo de
IT), no un producto multiusuario -- así que un solo usuario admin con
contraseña por variable de entorno es la solución correcta, no una
tabla de usuarios ni OAuth (eso sería sobre-ingeniería para este caso).

La contraseña NUNCA se guarda en texto plano: se compara su hash contra
el hash de la variable de entorno AUTH_PASSWORD_HASH.

CONFIGURACIÓN (obligatoria en producción):

1. Genera el hash de tu contraseña una sola vez:
     python3 -c "from werkzeug.security import generate_password_hash; print(generate_password_hash('tu_contraseña_aquí'))"

2. Guarda el resultado como variable de entorno (ver .env.example):
     AUTH_PASSWORD_HASH="pbkdf2:sha256:..."
     FLASK_SECRET_KEY="una_cadena_aleatoria_larga_y_secreta"

Si AUTH_PASSWORD_HASH no está configurado, la app se niega a arrancar
en modo producción (ver app.py) -- para evitar que alguien la despliegue
sin darse cuenta de que quedó sin protección.
"""

import os
import time
import threading
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import check_password_hash

AUTH_PASSWORD_HASH = os.environ.get("AUTH_PASSWORD_HASH")
AUTH_USERNAME = os.environ.get("AUTH_USERNAME", "admin")

login_manager = LoginManager()
login_manager.login_view = "login"

# --- Rate limiting simple contra fuerza bruta en /login ---
# En memoria del proceso -- suficiente para un solo worker (ver nota en
# app.py sobre por qué Gunicorn corre con -w 1). Si se despliega con más
# de un proceso, esto tendría que moverse a algo compartido (Redis).
_MAX_ATTEMPTS = 5
_LOCKOUT_SECONDS = 300  # 5 minutos
_failed_attempts = {}  # ip -> [timestamps de intentos fallidos recientes]
_lock = threading.Lock()


def is_rate_limited(client_ip):
    with _lock:
        attempts = _failed_attempts.get(client_ip, [])
        cutoff = time.time() - _LOCKOUT_SECONDS
        attempts = [t for t in attempts if t > cutoff]
        _failed_attempts[client_ip] = attempts
        return len(attempts) >= _MAX_ATTEMPTS


def register_failed_attempt(client_ip):
    with _lock:
        _failed_attempts.setdefault(client_ip, []).append(time.time())


def clear_failed_attempts(client_ip):
    with _lock:
        _failed_attempts.pop(client_ip, None)


class SingleUser(UserMixin):
    """Representa al único usuario admin de la instancia."""
    id = "admin"


@login_manager.user_loader
def load_user(user_id):
    if user_id == SingleUser.id:
        return SingleUser()
    return None


def verify_credentials(username, password):
    if not AUTH_PASSWORD_HASH:
        return False
    if username != AUTH_USERNAME:
        return False
    return check_password_hash(AUTH_PASSWORD_HASH, password)


def is_auth_configured():
    return bool(AUTH_PASSWORD_HASH)


def init_login(app):
    login_manager.init_app(app)

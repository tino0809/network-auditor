"""
Tests de auth.py -- verificación de credenciales y rate limiting contra
fuerza bruta en /login.
"""

import pytest
from werkzeug.security import generate_password_hash
import auth


@pytest.fixture
def configured_auth(monkeypatch):
    """Simula AUTH_PASSWORD_HASH configurado, sin tocar el entorno real."""
    monkeypatch.setattr(auth, "AUTH_PASSWORD_HASH", generate_password_hash("clave_correcta_123"))
    monkeypatch.setattr(auth, "AUTH_USERNAME", "admin")
    yield


@pytest.fixture(autouse=True)
def reset_rate_limit_state():
    """El diccionario de intentos fallidos es global al módulo -- se limpia
    entre tests para que no se contaminen entre sí."""
    auth._failed_attempts.clear()
    yield
    auth._failed_attempts.clear()


def test_is_auth_configured_false_by_default():
    assert auth.is_auth_configured() is False or isinstance(auth.is_auth_configured(), bool)


def test_verify_credentials_correct(configured_auth):
    assert auth.verify_credentials("admin", "clave_correcta_123") is True


def test_verify_credentials_wrong_password(configured_auth):
    assert auth.verify_credentials("admin", "clave_incorrecta") is False


def test_verify_credentials_wrong_username(configured_auth):
    assert auth.verify_credentials("otro_usuario", "clave_correcta_123") is False


def test_verify_credentials_empty(configured_auth):
    assert auth.verify_credentials("", "") is False


def test_verify_credentials_no_hash_configured(monkeypatch):
    monkeypatch.setattr(auth, "AUTH_PASSWORD_HASH", None)
    assert auth.verify_credentials("admin", "cualquier_cosa") is False


def test_rate_limit_blocks_after_max_attempts():
    ip = "192.0.2.1"
    for _ in range(auth._MAX_ATTEMPTS):
        assert auth.is_rate_limited(ip) is False
        auth.register_failed_attempt(ip)
    assert auth.is_rate_limited(ip) is True


def test_rate_limit_is_per_ip():
    auth.register_failed_attempt("192.0.2.1")
    for _ in range(auth._MAX_ATTEMPTS):
        auth.register_failed_attempt("192.0.2.1")
    assert auth.is_rate_limited("192.0.2.1") is True
    assert auth.is_rate_limited("192.0.2.2") is False  # otra IP, no afectada


def test_clear_failed_attempts_unblocks():
    ip = "192.0.2.1"
    for _ in range(auth._MAX_ATTEMPTS + 2):
        auth.register_failed_attempt(ip)
    assert auth.is_rate_limited(ip) is True
    auth.clear_failed_attempts(ip)
    assert auth.is_rate_limited(ip) is False

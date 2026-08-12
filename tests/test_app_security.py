"""
Tests de extremo a extremo contra app.py -- convierte en permanente todo
lo que se validó manualmente durante la auditoría de seguridad: que los
payloads maliciosos identificados sigan siendo rechazados, y que el
flujo de login/logout funcione como debe.

IMPORTANTE: app.py decide en modo development vs production al momento
de import (lee FLASK_ENV una sola vez al cargar el módulo). Estos tests
fuerzan FLASK_ENV=development ANTES del import para probar la superficie
de la API sin pelear con el login, y usan un test client aparte con
login real para los tests específicos de autenticación.
"""

import os
import sys
import importlib

import pytest
from werkzeug.security import generate_password_hash


@pytest.fixture
def dev_client(monkeypatch):
    """Cliente de test con la app en modo development (sin login exigido)."""
    monkeypatch.setenv("FLASK_ENV", "development")
    # Aseguramos una reimportación limpia por si otro test ya cargó app.py
    # con otra configuración.
    for mod in ["app", "config"]:
        sys.modules.pop(mod, None)
    import app as app_module
    return app_module.app.test_client()


@pytest.fixture
def prod_client(monkeypatch):
    """Cliente de test con la app en modo production (login exigido)."""
    password_hash = generate_password_hash("clave_de_test_123")
    monkeypatch.setenv("FLASK_ENV", "production")
    monkeypatch.setenv("AUTH_PASSWORD_HASH", password_hash)
    monkeypatch.setenv("AUTH_USERNAME", "admin")
    monkeypatch.setenv("FLASK_SECRET_KEY", "clave_secreta_fija_para_tests")
    for mod in ["app", "config", "auth"]:
        sys.modules.pop(mod, None)
    import app as app_module
    app_module.auth._failed_attempts.clear()
    return app_module.app.test_client()


# ---------- Payloads maliciosos: deben rechazarse con 400, nunca ejecutarse ----------

def test_scan_rejects_nmap_argument_injection(dev_client):
    r = dev_client.post("/api/scan", json={"network": "--script=/tmp/evil.nse"})
    assert r.status_code == 400


def test_scan_rejects_shell_metacharacters(dev_client):
    r = dev_client.post("/api/scan", json={"network": "; rm -rf /"})
    assert r.status_code == 400


def test_scan_accepts_valid_cidr(dev_client):
    r = dev_client.post("/api/scan", json={"network": "192.168.0.0/24"})
    # 200 aunque nmap no esté disponible en el entorno de test -- el punto
    # es que la validación de formato no lo rechace, y que un nmap ausente
    # no tumbe el proceso (devuelve lista vacía, no sys.exit).
    assert r.status_code == 200


def test_capture_start_rejects_path_traversal_ip(dev_client):
    r = dev_client.post("/api/capture/start", json={"ip": "../../etc/passwd", "interface": "en0"})
    assert r.status_code == 400


def test_capture_start_rejects_interface_injection(dev_client):
    r = dev_client.post("/api/capture/start", json={"ip": "192.168.0.102", "interface": "; rm -rf /"})
    assert r.status_code == 400


def test_live_start_rejects_invalid_ip(dev_client):
    r = dev_client.post("/api/live/start", json={"ip": "192.168.0.1; rm -rf /", "interface": "en0"})
    assert r.status_code == 400


def test_reports_csv_rejects_path_traversal_dataset(dev_client):
    r = dev_client.get("/api/reports/csv/..%2F..%2F..%2Fetc%2Fpasswd")
    assert r.status_code in (400, 404)


def test_reports_csv_rejects_unknown_dataset(dev_client):
    r = dev_client.get("/api/reports/csv/no_existe")
    assert r.status_code in (400, 404)


def test_reports_csv_accepts_valid_dataset(dev_client):
    r = dev_client.get("/api/reports/csv/devices")
    assert r.status_code == 200
    assert r.content_type.startswith("text/csv")


def test_reports_pdf_downloads_successfully(dev_client):
    r = dev_client.get("/api/reports/pdf")
    assert r.status_code == 200
    assert r.data[:4] == b"%PDF"


# ---------- Autenticación en modo producción ----------

def test_production_blocks_unauthenticated_dashboard(prod_client):
    r = prod_client.get("/", follow_redirects=False)
    assert r.status_code == 302  # redirige a /login


def test_production_blocks_unauthenticated_api(prod_client):
    r = prod_client.get("/api/devices", follow_redirects=False)
    assert r.status_code in (302, 401)


def test_login_rejects_wrong_password(prod_client):
    r = prod_client.post("/login", data={"username": "admin", "password": "incorrecta"})
    assert b"incorrectos" in r.data


def test_login_accepts_correct_credentials(prod_client):
    r = prod_client.post(
        "/login", data={"username": "admin", "password": "clave_de_test_123"},
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert b"AUDITOR DE RED" in r.data


def test_authenticated_session_can_access_api(prod_client):
    prod_client.post("/login", data={"username": "admin", "password": "clave_de_test_123"})
    r = prod_client.get("/api/devices")
    assert r.status_code == 200


def test_logout_revokes_access(prod_client):
    prod_client.post("/login", data={"username": "admin", "password": "clave_de_test_123"})
    prod_client.get("/logout")
    r = prod_client.get("/api/devices", follow_redirects=False)
    assert r.status_code in (302, 401)


def test_login_rate_limited_after_max_failed_attempts(prod_client):
    for _ in range(5):
        prod_client.post("/login", data={"username": "admin", "password": "incorrecta"})

    # Incluso con la contraseña CORRECTA, el sexto intento debe bloquearse.
    r = prod_client.post("/login", data={"username": "admin", "password": "clave_de_test_123"})
    assert b"Demasiados intentos" in r.data


# ---------- Log de auditoría ----------

def test_audited_actions_appear_in_audit_log(dev_client):
    dev_client.post("/api/scan", json={"network": "192.168.0.0/24"})
    dev_client.get("/api/reports/pdf")

    r = dev_client.get("/api/audit")
    entries = r.get_json()
    actions = {e["action"] for e in entries}
    assert "scan" in actions
    assert "download_report_pdf" in actions

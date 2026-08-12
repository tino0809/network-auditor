"""
app.py
------
Dashboard web para el auditor de red / SOC ligero. Diseñado para
desplegarse en la red interna de una empresa (o detrás de VPN), nunca
expuesto directamente a internet público -- ver README, sección
"Despliegue en producción".

DESARROLLO (en tu propia Mac, sin login):
    export FLASK_ENV=development
    sudo python3 app.py

PRODUCCIÓN (con login obligatorio, vía Gunicorn):
    export FLASK_ENV=production
    export FLASK_SECRET_KEY="..."
    export AUTH_PASSWORD_HASH="..."
    sudo gunicorn -w 1 -b 0.0.0.0:5000 app:app

(-w 1 es intencional: los módulos de sniffing/captura mantienen estado
en memoria de proceso; con más de un worker cada uno tendría su propio
estado y verías datos inconsistentes entre requests. Para escalar más
allá de un proceso, ese estado tendría que moverse a una base de datos
compartida -- ver nota en el README.)
"""

import sys
from flask import Flask, render_template, jsonify, request, send_from_directory, redirect, url_for, Response
from flask_login import login_required, login_user, logout_user, current_user

from config import Config
import auth
from scanner import init_db, get_all_devices, get_recent_alerts, scan_network, update_database
from notifier import notify_new_devices
from dns_logger import (
    start_dns_monitor, stop_dns_monitor, get_status as get_dns_status,
    get_recent_dns, get_domain_summary, init_dns_table,
)
from capture import start_capture, stop_capture, list_captures, CAPTURE_DIR, init_capture_table
from live_capture import start_live_session, stop_live_session, list_live_sessions
from flow_monitor import (
    start_flow_monitor, stop_flow_monitor, get_status as get_flow_status,
    get_top_talkers, get_protocol_breakdown, get_recent_flows, init_flow_table,
)
from threat_intel import run_all_detections, get_recent_threat_alerts, init_threat_table
from reports import generate_csv, generate_pdf_report
from validators import is_valid_ip, is_valid_network, is_valid_interface, is_valid_dataset_name
from audit import log_action, get_recent_audit_log, init_audit_table

app = Flask(__name__)
app.config.from_object(Config)

# --- Chequeo de seguridad al arrancar ---
# En producción, si no hay contraseña configurada, la app se niega a
# arrancar -- mejor fallar ruidosamente ahora que quedar expuesta sin
# login por accidente.
if Config.IS_PRODUCTION and not auth.is_auth_configured():
    print(
        "\n[ERROR] FLASK_ENV=production pero AUTH_PASSWORD_HASH no está configurada.\n"
        "        La app NO va a arrancar sin autenticación en modo producción.\n"
        "        Genera un hash con:\n"
        "          python3 -c \"from werkzeug.security import generate_password_hash; "
        "print(generate_password_hash('tu_contraseña'))\"\n"
        "        y expórtalo como AUTH_PASSWORD_HASH antes de arrancar.\n"
        "        (Para desarrollo local sin login, usa FLASK_ENV=development.)\n",
        file=sys.stderr,
    )
    sys.exit(1)

auth.init_login(app)

# Se inicializan las tablas al cargar el módulo (no solo al correr "python app.py"
# directamente), para que funcione igual bajo cualquier servidor WSGI.
init_db()
init_dns_table()
init_capture_table()
init_flow_table()
init_threat_table()
init_audit_table()


def _require_login(view):
    """
    En modo development no exige login (para no estorbar mientras
    pruebas en tu propia Mac); en production siempre lo exige.
    """
    if Config.IS_PRODUCTION:
        return login_required(view)
    return view


# ---------- Autenticación ----------

@app.route("/login", methods=["GET", "POST"])
def login():
    if not Config.IS_PRODUCTION:
        return redirect(url_for("dashboard"))

    error = None
    if request.method == "POST":
        client_ip = request.remote_addr or "unknown"

        if auth.is_rate_limited(client_ip):
            error = "Demasiados intentos fallidos. Espera unos minutos e intenta de nuevo."
        else:
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            if auth.verify_credentials(username, password):
                auth.clear_failed_attempts(client_ip)
                login_user(auth.SingleUser())
                log_action("login_success", "", client_ip)
                return redirect(url_for("dashboard"))
            auth.register_failed_attempt(client_ip)
            log_action("login_failed", f"username={username}", client_ip)
            error = "Usuario o contraseña incorrectos."

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    logout_user()
    return redirect(url_for("login"))


@app.route("/")
@_require_login
def dashboard():
    return render_template("dashboard.html")


# ---------- Inventario de dispositivos ----------

@app.route("/api/devices")
@_require_login
def api_devices():
    return jsonify(get_all_devices())


@app.route("/api/alerts")
@_require_login
def api_alerts():
    return jsonify(get_recent_alerts())


@app.route("/api/scan", methods=["POST"])
@_require_login
def api_scan():
    """Dispara un escaneo manual bajo demanda desde el dashboard."""
    network = request.json.get("network", Config.DEFAULT_NETWORK_RANGE)
    if not is_valid_network(network):
        return jsonify({"error": "Rango de red inválido. Usa formato IP o CIDR, ej. 192.168.0.0/24."}), 400
    devices = scan_network(network)
    new_devices = update_database(devices)
    if new_devices:
        notify_new_devices(new_devices)
    log_action("scan", f"network={network} found={len(devices)} new={len(new_devices)}", request.remote_addr)
    return jsonify({
        "scanned": len(devices),
        "new": len(new_devices),
        "new_devices": new_devices
    })


# ---------- Visibilidad DNS (metadatos de red) ----------

@app.route("/api/dns")
@_require_login
def api_dns():
    ip = request.args.get("ip")
    return jsonify(get_recent_dns(ip=ip))


@app.route("/api/dns/summary")
@_require_login
def api_dns_summary():
    ip = request.args.get("ip")
    return jsonify(get_domain_summary(ip=ip))


@app.route("/api/dns/status")
@_require_login
def api_dns_status():
    return jsonify(get_dns_status())


@app.route("/api/dns/start", methods=["POST"])
@_require_login
def api_dns_start():
    interface = (request.json or {}).get("interface") or None
    if interface and not is_valid_interface(interface):
        return jsonify({"error": "Nombre de interfaz inválido."}), 400
    result = start_dns_monitor(interface)
    return jsonify(result)


@app.route("/api/dns/stop", methods=["POST"])
@_require_login
def api_dns_stop():
    result = stop_dns_monitor()
    return jsonify(result)


# ---------- Captura de paquetes por dispositivo (estilo Wireshark) ----------

@app.route("/api/capture/start", methods=["POST"])
@_require_login
def api_capture_start():
    data = request.json or {}
    ip = data.get("ip")
    interface = data.get("interface", Config.DEFAULT_INTERFACE)
    if not is_valid_ip(ip):
        return jsonify({"error": "IP de dispositivo inválida."}), 400
    if not is_valid_interface(interface):
        return jsonify({"error": "Nombre de interfaz inválido."}), 400
    result = start_capture(ip, interface)
    log_action("capture_start", f"ip={ip} interface={interface}", request.remote_addr)
    return jsonify(result)


@app.route("/api/capture/stop", methods=["POST"])
@_require_login
def api_capture_stop():
    data = request.json or {}
    ip = data.get("ip")
    result = stop_capture(ip)
    log_action("capture_stop", f"ip={ip}", request.remote_addr)
    return jsonify(result)


@app.route("/api/captures")
@_require_login
def api_captures():
    return jsonify(list_captures())


@app.route("/downloads/<path:filename>")
@_require_login
def download_capture(filename):
    """Sirve el archivo .pcap para descargar y abrir en Wireshark."""
    log_action("download_pcap", f"filename={filename}", request.remote_addr)
    return send_from_directory(CAPTURE_DIR, filename, as_attachment=True)


# ---------- Wireshark en vivo (live capture vía FIFO) ----------

@app.route("/api/live/start", methods=["POST"])
@_require_login
def api_live_start():
    data = request.json or {}
    ip = data.get("ip")
    interface = data.get("interface", Config.DEFAULT_INTERFACE)
    if not is_valid_ip(ip):
        return jsonify({"error": "IP de dispositivo inválida."}), 400
    if not is_valid_interface(interface):
        return jsonify({"error": "Nombre de interfaz inválido."}), 400
    result = start_live_session(ip, interface)
    log_action("live_capture_start", f"ip={ip} interface={interface}", request.remote_addr)
    return jsonify(result)


@app.route("/api/live/stop", methods=["POST"])
@_require_login
def api_live_stop():
    data = request.json or {}
    ip = data.get("ip")
    result = stop_live_session(ip)
    log_action("live_capture_stop", f"ip={ip}", request.remote_addr)
    return jsonify(result)


@app.route("/api/live/list")
@_require_login
def api_live_list():
    return jsonify(list_live_sessions())


# ---------- Flujos de red / NetFlow (ntopng-style) ----------

@app.route("/api/flows/status")
@_require_login
def api_flows_status():
    return jsonify(get_flow_status())


@app.route("/api/flows/start", methods=["POST"])
@_require_login
def api_flows_start():
    interface = (request.json or {}).get("interface") or None
    if interface and not is_valid_interface(interface):
        return jsonify({"error": "Nombre de interfaz inválido."}), 400
    result = start_flow_monitor(interface)
    return jsonify(result)


@app.route("/api/flows/stop", methods=["POST"])
@_require_login
def api_flows_stop():
    result = stop_flow_monitor()
    return jsonify(result)


@app.route("/api/flows/top-talkers")
@_require_login
def api_flows_top_talkers():
    minutes = int(request.args.get("minutes", 60))
    return jsonify(get_top_talkers(minutes=minutes))


@app.route("/api/flows/protocols")
@_require_login
def api_flows_protocols():
    minutes = int(request.args.get("minutes", 60))
    return jsonify(get_protocol_breakdown(minutes=minutes))


@app.route("/api/flows/recent")
@_require_login
def api_flows_recent():
    ip = request.args.get("ip")
    return jsonify(get_recent_flows(ip=ip))


# ---------- Detección de amenazas (IDS ligero sobre metadatos) ----------

@app.route("/api/threats/scan", methods=["POST"])
@_require_login
def api_threats_scan():
    """Corre todas las heurísticas de detección bajo demanda."""
    return jsonify(run_all_detections())


@app.route("/api/threats")
@_require_login
def api_threats():
    return jsonify(get_recent_threat_alerts())


# ---------- Reportes descargables ----------

@app.route("/api/reports/pdf")
@_require_login
def api_report_pdf():
    hours = int(request.args.get("hours", 24))
    pdf_bytes, filename = generate_pdf_report(hours=hours)
    log_action("download_report_pdf", f"hours={hours}", request.remote_addr)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.route("/api/reports/csv/<dataset>")
@_require_login
def api_report_csv(dataset):
    if not is_valid_dataset_name(dataset):
        return jsonify({"error": "Nombre de dataset inválido."}), 400
    csv_bytes, filename = generate_csv(dataset)
    if csv_bytes is None:
        return jsonify({"error": f"Dataset desconocido: {dataset}"}), 404
    log_action("download_report_csv", f"dataset={dataset}", request.remote_addr)
    return Response(
        csv_bytes,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.route("/api/audit")
@_require_login
def api_audit():
    return jsonify(get_recent_audit_log())


if __name__ == "__main__":
    # Servidor de desarrollo. En producción usar Gunicorn (ver README y Dockerfile).
    app.run(host=Config.HOST, port=Config.PORT, debug=not Config.IS_PRODUCTION)

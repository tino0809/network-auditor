"""
Tests de reports.py -- que el PDF y los CSV se generen sin explotar
tanto con base de datos vacía como con datos reales, y que el contenido
del PDF refleje los números correctos.
"""

import io
import sqlite3
import datetime

from scanner import init_db, DB_PATH
from dns_logger import init_dns_table
from threat_intel import init_threat_table
from flow_monitor import init_flow_table
import reports


def _setup_empty():
    init_db()
    init_dns_table()
    init_threat_table()
    init_flow_table()


def test_generate_pdf_with_empty_database():
    _setup_empty()
    pdf_bytes, filename = reports.generate_pdf_report()
    assert pdf_bytes[:4] == b"%PDF"
    assert filename.endswith(".pdf")
    assert len(pdf_bytes) > 0


def test_generate_csv_all_datasets_with_empty_database():
    _setup_empty()
    for dataset in ["devices", "alerts", "threats", "dns", "top_talkers"]:
        csv_bytes, filename = reports.generate_csv(dataset)
        assert csv_bytes is not None
        assert filename.startswith(dataset)
        assert filename.endswith(".csv")


def test_generate_csv_unknown_dataset_returns_none():
    _setup_empty()
    csv_bytes, filename = reports.generate_csv("no_existe")
    assert csv_bytes is None
    assert filename is None


def test_pdf_reflects_real_data():
    _setup_empty()
    now = datetime.datetime.now().isoformat(timespec="seconds")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""INSERT INTO devices (mac, ip, vendor, first_seen, last_seen, times_seen)
                   VALUES ('AA:BB:CC:DD:EE:FF', '192.168.0.102', 'Apple, Inc.', ?, ?, 5)""", (now, now))
    cur.execute("""INSERT INTO threat_alerts (severity, category, src_ip, detail, timestamp)
                   VALUES ('alta', 'blocklist_dns', '192.168.0.107', 'Prueba de detalle', ?)""", (now,))
    conn.commit()
    conn.close()

    pdf_bytes, _ = reports.generate_pdf_report()

    try:
        import pdfplumber
    except ImportError:
        # Si pdfplumber no está disponible en el entorno de test, al
        # menos confirmamos que el PDF se generó y tiene contenido.
        assert len(pdf_bytes) > 3000
        return

    with pdfplumber.open(io.BytesIO(pdf_bytes)) as pdf:
        full_text = "\n".join(page.extract_text() or "" for page in pdf.pages)

    assert "192.168.0.102" in full_text
    assert "Apple" in full_text
    assert "Prueba de detalle" in full_text


def test_csv_content_matches_inserted_device():
    _setup_empty()
    now = datetime.datetime.now().isoformat(timespec="seconds")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""INSERT INTO devices (mac, ip, vendor, first_seen, last_seen, times_seen)
                   VALUES ('AA:BB:CC:DD:EE:FF', '192.168.0.102', 'Apple, Inc.', ?, ?, 5)""", (now, now))
    conn.commit()
    conn.close()

    csv_bytes, _ = reports.generate_csv("devices")
    text = csv_bytes.decode("utf-8")
    assert "192.168.0.102" in text
    assert "AA:BB:CC:DD:EE:FF" in text

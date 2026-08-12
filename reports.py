"""
reports.py
----------
Generación de reportes descargables: un PDF ejecutivo (resumen para
compartir con el equipo o dirección) y exportes CSV por dataset (para
análisis en Excel/Sheets o para alimentar otra herramienta).

Ningún reporte incluye contenido de comunicaciones -- son los mismos
metadatos que ya muestra el dashboard (inventario, alertas, amenazas,
tráfico, DNS), simplemente empaquetados para descargar y compartir.
"""

import csv
import io
import datetime

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import cm
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
)

from scanner import get_all_devices, get_recent_alerts
from threat_intel import get_recent_threat_alerts
from flow_monitor import get_top_talkers, get_protocol_breakdown
from dns_logger import get_domain_summary

DATASET_FIELDS = {
    "devices": ["ip", "mac", "vendor", "label", "first_seen", "last_seen", "times_seen"],
    "alerts": ["timestamp", "mac", "ip", "vendor", "message"],
    "threats": ["timestamp", "severity", "category", "src_ip", "detail"],
    "dns": ["domain", "count", "last_seen"],
    "top_talkers": ["src_ip", "total_bytes", "total_packets", "distinct_destinations"],
}

DATASET_LOADERS = {
    "devices": lambda: get_all_devices(),
    "alerts": lambda: get_recent_alerts(),
    "threats": lambda: get_recent_threat_alerts(limit=500),
    "dns": lambda: get_domain_summary(),
    "top_talkers": lambda: get_top_talkers(minutes=1440, limit=100),
}


def generate_csv(dataset):
    """
    Genera un CSV en memoria para el dataset pedido. Devuelve (bytes, filename)
    o (None, None) si el dataset no existe.
    """
    if dataset not in DATASET_LOADERS:
        return None, None

    rows = DATASET_LOADERS[dataset]()
    fields = DATASET_FIELDS[dataset]

    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)

    filename = f"{dataset}_{datetime.date.today().isoformat()}.csv"
    return buffer.getvalue().encode("utf-8"), filename


def _styled_table(data, col_widths=None, header_bg=colors.HexColor("#10151a")):
    """Tabla con estilo consistente para todo el reporte."""
    t = Table(data, colWidths=col_widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), header_bg),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 8),
        ("TOPPADDING", (0, 0), (-1, 0), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f7f7")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 1), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 5),
    ]))
    return t


def generate_pdf_report(hours=24):
    """
    Genera un reporte ejecutivo en PDF con: resumen, inventario de
    dispositivos, alertas recientes, hallazgos de detección de amenazas,
    y top talkers de tráfico. Devuelve (bytes, filename).
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=letter,
        topMargin=2 * cm, bottomMargin=2 * cm, leftMargin=1.8 * cm, rightMargin=1.8 * cm,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle", parent=styles["Title"], fontSize=20, spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle", parent=styles["Normal"], fontSize=10,
        textColor=colors.HexColor("#5f6f78"), spaceAfter=20,
    )
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], spaceBefore=18, spaceAfter=8)
    body = styles["Normal"]

    story = []
    now = datetime.datetime.now()

    # --- Portada / resumen ejecutivo ---
    story.append(Paragraph("Auditor de Red — Reporte de Seguridad", title_style))
    story.append(Paragraph(
        f"Generado el {now.strftime('%Y-%m-%d %H:%M')} &middot; "
        f"Ventana analizada: últimas {hours} horas",
        subtitle_style,
    ))

    devices = get_all_devices()
    alerts = get_recent_alerts()
    threats = get_recent_threat_alerts(limit=500)
    talkers = get_top_talkers(minutes=hours * 60, limit=10)

    severity_counts = {"alta": 0, "media": 0, "baja": 0}
    for t in threats:
        sev = t.get("severity", "baja")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    summary_data = [
        ["Métrica", "Valor"],
        ["Dispositivos en inventario", str(len(devices))],
        ["Alertas de dispositivo nuevo", str(len(alerts))],
        ["Hallazgos de amenazas (total)", str(len(threats))],
        ["  · Severidad alta", str(severity_counts.get("alta", 0))],
        ["  · Severidad media", str(severity_counts.get("media", 0))],
        ["  · Severidad baja", str(severity_counts.get("baja", 0))],
    ]
    story.append(_styled_table(summary_data, col_widths=[10 * cm, 6 * cm]))

    # --- Inventario de dispositivos ---
    story.append(Paragraph("Inventario de dispositivos", h2))
    if devices:
        rows = [["IP", "MAC", "Fabricante", "Primera vez", "Última vez", "Veces visto"]]
        for d in devices[:50]:
            rows.append([
                d.get("ip", ""), d.get("mac", ""), (d.get("vendor") or "")[:28],
                (d.get("first_seen") or "")[:16], (d.get("last_seen") or "")[:16],
                str(d.get("times_seen", "")),
            ])
        story.append(_styled_table(rows, col_widths=[2.6*cm, 3.4*cm, 4.2*cm, 2.9*cm, 2.9*cm, 2*cm]))
        if len(devices) > 50:
            story.append(Spacer(1, 6))
            story.append(Paragraph(
                f"Mostrando 50 de {len(devices)} dispositivos. Descarga el CSV completo desde el dashboard.",
                body))
    else:
        story.append(Paragraph("Sin dispositivos registrados todavía.", body))

    # --- Hallazgos de detección de amenazas ---
    story.append(PageBreak())
    story.append(Paragraph("Hallazgos de detección de amenazas", h2))
    if threats:
        rows = [["Fecha", "Severidad", "Categoría", "Origen", "Detalle"]]
        for t in threats[:40]:
            rows.append([
                (t.get("timestamp") or "")[:16], t.get("severity", ""),
                t.get("category", ""), t.get("src_ip", ""),
                (t.get("detail") or "")[:70],
            ])
        story.append(_styled_table(rows, col_widths=[2.6*cm, 1.8*cm, 2.6*cm, 2.6*cm, 7.4*cm]))
    else:
        story.append(Paragraph(
            "Sin hallazgos registrados. Corre el análisis de amenazas desde el dashboard "
            "para poblar esta sección.", body))

    # --- Alertas de dispositivos nuevos ---
    story.append(Paragraph("Alertas de dispositivos nuevos", h2))
    if alerts:
        rows = [["Fecha", "IP", "MAC", "Mensaje"]]
        for a in alerts[:40]:
            rows.append([
                (a.get("timestamp") or "")[:16], a.get("ip", ""), a.get("mac", ""),
                (a.get("message") or "")[:60],
            ])
        story.append(_styled_table(rows, col_widths=[2.6*cm, 2.6*cm, 3.4*cm, 8.4*cm]))
    else:
        story.append(Paragraph("Sin alertas registradas.", body))

    # --- Top talkers (NetFlow) ---
    story.append(PageBreak())
    story.append(Paragraph(f"Tráfico de red — top dispositivos (últimas {hours}h)", h2))
    if talkers:
        rows = [["IP", "Datos totales (bytes)", "Paquetes", "Destinos distintos"]]
        for t in talkers:
            rows.append([
                t.get("src_ip", ""), f"{t.get('total_bytes', 0):,}",
                str(t.get("total_packets", "")), str(t.get("distinct_destinations", "")),
            ])
        story.append(_styled_table(rows, col_widths=[4*cm, 5*cm, 3*cm, 4*cm]))
    else:
        story.append(Paragraph(
            "Sin datos de tráfico. Activa el monitoreo NetFlow desde el dashboard "
            "para poblar esta sección.", body))

    story.append(Spacer(1, 20))
    story.append(Paragraph(
        "Reporte generado automáticamente a partir de metadatos de red (inventario, DNS, "
        "flujos, detecciones). No contiene contenido de comunicaciones de ningún dispositivo.",
        ParagraphStyle("Footer", parent=body, fontSize=7.5, textColor=colors.HexColor("#888888")),
    ))

    doc.build(story)
    filename = f"reporte_seguridad_{now.strftime('%Y%m%d_%H%M')}.pdf"
    return buffer.getvalue(), filename

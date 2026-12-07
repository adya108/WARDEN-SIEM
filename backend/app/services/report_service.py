"""SOC Reporting Service: Generates structured summary analytics, CSV, and ReportLab PDF exports."""

import csv
from datetime import datetime, timezone
import io
from typing import Any, Dict, List
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models import Alert, Incident, SecurityEvent


def build_report_summary(db: Session) -> Dict[str, Any]:
    total_events = db.query(SecurityEvent).count()
    total_alerts = db.query(Alert).count()
    total_incidents = db.query(Incident).count()
    failed_logins = db.query(SecurityEvent).filter(SecurityEvent.event_id == 4625).count()
    successful_logins = db.query(SecurityEvent).filter(SecurityEvent.event_id == 4624).count()

    severity_rows = (
        db.query(Alert.severity, func.count(Alert.id))
        .group_by(Alert.severity)
        .all()
    )
    severity_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for sev, cnt in severity_rows:
        if sev in severity_dist:
            severity_dist[sev] = cnt

    rule_rows = (
        db.query(Alert.rule_key, func.count(Alert.id))
        .group_by(Alert.rule_key)
        .order_by(func.count(Alert.id).desc())
        .all()
    )
    top_rules = [{"rule_key": rk, "count": cnt} for rk, cnt in rule_rows]

    failed_ip_rows = (
        db.query(SecurityEvent.source_ip, func.count(SecurityEvent.id))
        .filter(SecurityEvent.event_id == 4625, SecurityEvent.source_ip.isnot(None))
        .group_by(SecurityEvent.source_ip)
        .order_by(func.count(SecurityEvent.id).desc())
        .limit(8)
        .all()
    )
    top_failed_ips = [{"source_ip": ip, "failed_attempts": cnt} for ip, cnt in failed_ip_rows]

    failed_user_rows = (
        db.query(SecurityEvent.username, func.count(SecurityEvent.id))
        .filter(SecurityEvent.event_id == 4625)
        .group_by(SecurityEvent.username)
        .order_by(func.count(SecurityEvent.id).desc())
        .limit(8)
        .all()
    )
    top_failed_users = [{"username": u, "failed_attempts": cnt} for u, cnt in failed_user_rows]

    incidents: List[Incident] = db.query(Incident).order_by(Incident.created_at.desc()).limit(20).all()
    incident_rows = [
        {
            "incident_uid": inc.incident_uid,
            "title": inc.title,
            "severity": inc.severity,
            "status": inc.status,
            "assigned_to": inc.assigned_to or "Unassigned",
            "created_at": inc.created_at.isoformat(),
        }
        for inc in incidents
    ]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "totals": {
            "security_events": total_events,
            "alerts": total_alerts,
            "incidents": total_incidents,
            "failed_logins": failed_logins,
            "successful_logins": successful_logins,
        },
        "alert_severity_distribution": severity_dist,
        "threat_detection_stats": top_rules,
        "failed_login_analysis": {
            "top_source_ips": top_failed_ips,
            "top_targeted_users": top_failed_users,
        },
        "recent_incidents": incident_rows,
    }


def generate_csv_report(db: Session) -> str:
    """Export alerts, incidents, and summary metrics into a clean RFC-4180 CSV document."""
    summary = build_report_summary(db)
    alerts = db.query(Alert).order_by(Alert.detected_at.desc()).all()
    incidents = db.query(Incident).order_by(Incident.created_at.desc()).all()

    buf = io.StringIO()
    writer = csv.writer(buf)

    writer.writerow(["WARDEN SIEM - SOC EXECUTIVE REPORT"])
    writer.writerow(["Generated At (UTC)", summary["generated_at"]])
    writer.writerow([])

    writer.writerow(["SUMMARY METRICS"])
    for key, val in summary["totals"].items():
        writer.writerow([key, val])
    writer.writerow([])

    writer.writerow(["ALERT SEVERITY DISTRIBUTION"])
    for sev, cnt in summary["alert_severity_distribution"].items():
        writer.writerow([sev.upper(), cnt])
    writer.writerow([])

    writer.writerow(["ALERTS DETAIL"])
    writer.writerow(["Alert UID", "Title", "Rule", "Severity", "Status", "Hostname", "Username", "Source IP", "Data Source", "Detected At"])
    for a in alerts:
        writer.writerow([
            a.alert_uid,
            a.title,
            a.rule_key,
            a.severity,
            a.status,
            a.hostname or "",
            a.username or "",
            a.source_ip or "",
            a.data_source,
            a.detected_at.isoformat(),
        ])
    writer.writerow([])

    writer.writerow(["INCIDENTS DETAIL"])
    writer.writerow(["Incident UID", "Title", "Severity", "Status", "Assigned To", "Created By", "Created At", "Resolved At"])
    for inc in incidents:
        writer.writerow([
            inc.incident_uid,
            inc.title,
            inc.severity,
            inc.status,
            inc.assigned_to or "Unassigned",
            inc.created_by,
            inc.created_at.isoformat(),
            inc.resolved_at.isoformat() if inc.resolved_at else "",
        ])

    return buf.getvalue()


def generate_pdf_report(db: Session) -> bytes:
    """Generate a formatted multi-section SOC PDF report using ReportLab."""
    summary = build_report_summary(db)
    alerts = db.query(Alert).order_by(Alert.detected_at.desc()).limit(20).all()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "WardenTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    section_style = ParagraphStyle(
        "WardenSection",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0284c7"),
        spaceBefore=12,
        spaceAfter=6,
    )

    elements = [
        Paragraph("WARDEN SIEM — SOC Threat & Incident Report", title_style),
        Paragraph(f"Generated UTC: {summary['generated_at']}", styles["Normal"]),
        Spacer(1, 10),
        Paragraph("1. Executive Telemetry Summary", section_style),
    ]

    totals = summary["totals"]
    sev = summary["alert_severity_distribution"]
    summary_table = Table(
        [
            ["Metric", "Value", "Alert Severity", "Count"],
            ["Total Security Events", str(totals["security_events"]), "Critical", str(sev["critical"])],
            ["Total Alerts", str(totals["alerts"]), "High", str(sev["high"])],
            ["Total Incidents", str(totals["incidents"]), "Medium", str(sev["medium"])],
            ["Failed Logins (4625)", str(totals["failed_logins"]), "Low", str(sev["low"])],
            ["Successful Logins (4624)", str(totals["successful_logins"]), "", ""],
        ],
        colWidths=[150, 80, 140, 80],
    )
    summary_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("PADDING", (0, 0), (-1, -1), 6),
        ])
    )
    elements.append(summary_table)

    elements.append(Paragraph("2. Failed Login Analysis (Top Offending IPs)", section_style))
    ip_rows = [["Source IP", "Failed Attempts"]] + [
        [item["source_ip"], str(item["failed_attempts"])]
        for item in summary["failed_login_analysis"]["top_source_ips"]
    ]
    if len(ip_rows) == 1:
        ip_rows.append(["None recorded", "0"])
    ip_table = Table(ip_rows, colWidths=[240, 120])
    ip_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("PADDING", (0, 0), (-1, -1), 5),
        ])
    )
    elements.append(ip_table)

    elements.append(Paragraph("3. Recent Security Alerts", section_style))
    alert_rows = [["UID", "Severity", "Status", "Host", "Title"]]
    for a in alerts[:12]:
        alert_rows.append([
            a.alert_uid,
            a.severity.upper(),
            a.status,
            a.hostname or "-",
            a.title[:48],
        ])
    if len(alert_rows) == 1:
        alert_rows.append(["-", "-", "-", "-", "No alerts recorded"])
    alert_table = Table(alert_rows, colWidths=[72, 62, 72, 84, 240])
    alert_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("PADDING", (0, 0), (-1, -1), 5),
        ])
    )
    elements.append(alert_table)

    elements.append(Paragraph("4. Incident Response Summary", section_style))
    inc_rows = [["UID", "Severity", "Status", "Assigned To", "Title"]]
    for inc in summary["recent_incidents"][:10]:
        inc_rows.append([
            inc["incident_uid"],
            inc["severity"].upper(),
            inc["status"],
            inc["assigned_to"],
            inc["title"][:48],
        ])
    if len(inc_rows) == 1:
        inc_rows.append(["-", "-", "-", "-", "No incidents recorded"])
    inc_table = Table(inc_rows, colWidths=[72, 62, 72, 84, 240])
    inc_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("PADDING", (0, 0), (-1, -1), 5),
        ])
    )
    elements.append(inc_table)

    doc.build(elements)
    return buf.getvalue()

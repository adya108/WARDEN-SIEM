"""SOC Dashboard Metrics, Trends, and Endpoint Telemetry Status Router."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import json
from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.database import get_db
from app.models import Alert, DetectionRule, Incident, SecurityEvent, User
from app.services.splunk_service import SplunkService

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/summary")
def get_dashboard_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    total_events = db.query(SecurityEvent).count()
    failed_logins = db.query(SecurityEvent).filter(SecurityEvent.event_id == 4625).count()
    successful_logins = db.query(SecurityEvent).filter(SecurityEvent.event_id == 4624).count()
    suspicious_activities = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.severity.in_(["high", "critical"]))
        .count()
    )

    active_incidents = (
        db.query(Incident)
        .filter(Incident.status.in_(["open", "investigating", "contained"]))
        .count()
    )

    sev_rows = (
        db.query(Alert.severity, func.count(Alert.id))
        .group_by(Alert.severity)
        .all()
    )
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for sev, cnt in sev_rows:
        if sev in severity_counts:
            severity_counts[sev] = cnt

    # Event trends grouped by hour bucket across recent events
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=24)
    recent_events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.timestamp >= since)
        .order_by(SecurityEvent.timestamp.asc())
        .all()
    )

    hourly_buckets = defaultdict(lambda: {"total": 0, "suspicious": 0, "failed_logins": 0})
    for h_offset in range(7, -1, -1):
        slot = (now - timedelta(hours=h_offset)).strftime("%H:00")
        hourly_buckets[slot]

    for ev in recent_events:
        ts = ev.timestamp if ev.timestamp.tzinfo else ev.timestamp.replace(tzinfo=timezone.utc)
        slot = ts.astimezone(timezone.utc).strftime("%H:00")
        hourly_buckets[slot]["total"] += 1
        if ev.severity in ("high", "critical"):
            hourly_buckets[slot]["suspicious"] += 1
        if ev.event_id == 4625:
            hourly_buckets[slot]["failed_logins"] += 1

    trends = [
        {"time": slot, **vals}
        for slot, vals in list(hourly_buckets.items())[-12:]
    ]

    # Threat detection statistics by rule
    rule_counts = dict(
        db.query(Alert.rule_key, func.count(Alert.id))
        .group_by(Alert.rule_key)
        .all()
    )
    rules = db.query(DetectionRule).all()
    detection_stats = [
        {
            "rule_key": r.rule_key,
            "name": r.name,
            "alerts_triggered": rule_counts.get(r.rule_key, 0),
            "enabled": r.enabled,
            "severity": r.severity,
        }
        for r in rules
    ]

    # Recent alerts
    recent_alerts_raw = db.query(Alert).order_by(Alert.detected_at.desc()).limit(6).all()
    recent_alerts = [
        {
            "id": a.id,
            "alert_uid": a.alert_uid,
            "title": a.title,
            "severity": a.severity,
            "status": a.status,
            "hostname": a.hostname,
            "username": a.username,
            "source_ip": a.source_ip,
            "data_source": a.data_source,
            "detected_at": a.detected_at.isoformat(),
            "incident_id": a.incident_id,
        }
        for a in recent_alerts_raw
    ]

    # Latest incidents
    latest_incidents_raw = db.query(Incident).order_by(Incident.created_at.desc()).limit(5).all()
    latest_incidents = [
        {
            "id": inc.id,
            "incident_uid": inc.incident_uid,
            "title": inc.title,
            "severity": inc.severity,
            "status": inc.status,
            "assigned_to": inc.assigned_to,
            "created_at": inc.created_at.isoformat(),
        }
        for inc in latest_incidents_raw
    ]

    # Recent security events
    recent_events_raw = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(8).all()
    recent_events_out = [
        {
            "id": ev.id,
            "event_uid": ev.event_uid,
            "timestamp": ev.timestamp.isoformat(),
            "event_id": ev.event_id,
            "source_type": ev.source_type,
            "hostname": ev.hostname,
            "username": ev.username,
            "source_ip": ev.source_ip,
            "severity": ev.severity,
            "description": ev.description,
            "data_source": ev.data_source,
        }
        for ev in recent_events_raw
    ]

    # Endpoint monitoring status derived from events & alerts
    host_rows = (
        db.query(
            SecurityEvent.hostname,
            func.count(SecurityEvent.id),
            func.max(SecurityEvent.timestamp),
        )
        .group_by(SecurityEvent.hostname)
        .all()
    )
    host_alert_counts = dict(
        db.query(Alert.hostname, func.count(Alert.id))
        .filter(Alert.status.in_(["new", "acknowledged", "investigating"]))
        .group_by(Alert.hostname)
        .all()
    )
    endpoints = []
    for host, ev_cnt, last_seen in host_rows:
        open_alerts = host_alert_counts.get(host, 0)
        endpoints.append({
            "hostname": host,
            "os": "Windows Server 2022" if "DC" in host or "SQL" in host else "Windows 11 Pro",
            "sysmon_status": "Active",
            "forwarder_status": "Online",
            "event_count": ev_cnt,
            "open_alerts": open_alerts,
            "risk_status": "Critical" if open_alerts >= 2 else ("Elevated" if open_alerts == 1 else "Healthy"),
            "last_seen": last_seen.isoformat() if last_seen else now.isoformat(),
        })

    splunk_status = SplunkService().get_status()
    simulated_events = db.query(SecurityEvent).filter(SecurityEvent.data_source == "simulated").count()
    live_events = db.query(SecurityEvent).filter(SecurityEvent.data_source == "splunk_live").count()

    return {
        "kpis": {
            "total_events": total_events,
            "total_alerts": sum(severity_counts.values()),
            "severity_counts": severity_counts,
            "active_incidents": active_incidents,
            "failed_logins": failed_logins,
            "successful_logins": successful_logins,
            "suspicious_activities": suspicious_activities,
        },
        "data_provenance": {
            "mode": splunk_status["mode"],
            "splunk_connected": splunk_status["connected"],
            "simulated_events_count": simulated_events,
            "splunk_live_events_count": live_events,
        },
        "event_trends": trends,
        "severity_distribution": [
            {"name": "Critical", "value": severity_counts["critical"], "color": "#ef4444"},
            {"name": "High", "value": severity_counts["high"], "color": "#f97316"},
            {"name": "Medium", "value": severity_counts["medium"], "color": "#eab308"},
            {"name": "Low", "value": severity_counts["low"], "color": "#06b6d4"},
        ],
        "detection_stats": detection_stats,
        "recent_alerts": recent_alerts,
        "latest_incidents": latest_incidents,
        "recent_events": recent_events_out,
        "endpoints": endpoints,
    }

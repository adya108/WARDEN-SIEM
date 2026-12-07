"""SOC Performance Analytics Service: Computes real metrics strictly from stored DB records."""

from datetime import timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.models import Alert, DetectionRule, Incident


def _utc(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def compute_soc_performance_metrics(db: Session) -> Dict[str, Any]:
    """Calculate MTTA, MTTR, False-Positive Rate, Confidence, and Rule Effectiveness from DB records."""
    alerts: List[Alert] = db.query(Alert).all()
    incidents: List[Incident] = db.query(Incident).all()
    rules: List[DetectionRule] = db.query(DetectionRule).all()

    total_alerts = len(alerts)
    fp_count = sum(1 for a in alerts if a.status == "false_positive")
    false_positive_rate = round((fp_count / total_alerts) * 100, 2) if total_alerts > 0 else 0.0

    avg_confidence = (
        round(sum(a.confidence_score for a in alerts) / total_alerts, 1)
        if total_alerts > 0
        else 0.0
    )

    # MTTA: Mean Time to Acknowledge across alerts that have acknowledged_at
    ack_deltas_min: List[float] = []
    for a in alerts:
        if a.acknowledged_at and a.detected_at:
            delta = (_utc(a.acknowledged_at) - _utc(a.detected_at)).total_seconds() / 60.0
            if delta >= 0:
                ack_deltas_min.append(delta)
    # Also include incident acknowledgement timestamps if present
    for inc in incidents:
        if inc.acknowledged_at and inc.created_at:
            delta = (_utc(inc.acknowledged_at) - _utc(inc.created_at)).total_seconds() / 60.0
            if delta >= 0:
                ack_deltas_min.append(delta)

    mtta_minutes: Optional[float] = (
        round(sum(ack_deltas_min) / len(ack_deltas_min), 2)
        if ack_deltas_min
        else None
    )

    # MTTR: Mean Time to Resolve across resolved/closed incidents (and resolved alerts fallback tracking)
    inc_resolve_deltas_min: List[float] = []
    for inc in incidents:
        if inc.resolved_at and inc.created_at:
            delta = (_utc(inc.resolved_at) - _utc(inc.created_at)).total_seconds() / 60.0
            if delta >= 0:
                inc_resolve_deltas_min.append(delta)

    alert_resolve_deltas_min: List[float] = []
    for a in alerts:
        if a.resolved_at and a.detected_at:
            delta = (_utc(a.resolved_at) - _utc(a.detected_at)).total_seconds() / 60.0
            if delta >= 0:
                alert_resolve_deltas_min.append(delta)

    mttr_minutes: Optional[float] = (
        round(sum(inc_resolve_deltas_min) / len(inc_resolve_deltas_min), 2)
        if inc_resolve_deltas_min
        else (round(sum(alert_resolve_deltas_min) / len(alert_resolve_deltas_min), 2) if alert_resolve_deltas_min else None)
    )

    severity_volume = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    status_volume = {"new": 0, "acknowledged": 0, "investigating": 0, "resolved": 0, "false_positive": 0}
    for a in alerts:
        if a.severity in severity_volume:
            severity_volume[a.severity] += 1
        if a.status in status_volume:
            status_volume[a.status] += 1

    inc_status_counts = {"open": 0, "investigating": 0, "contained": 0, "resolved": 0, "closed": 0}
    for inc in incidents:
        if inc.status in inc_status_counts:
            inc_status_counts[inc.status] += 1

    total_incidents = len(incidents)
    resolved_incidents = inc_status_counts["resolved"] + inc_status_counts["closed"]
    resolution_rate = round((resolved_incidents / total_incidents) * 100, 1) if total_incidents > 0 else 0.0

    # Detection rule effectiveness from actual stored alerts
    rule_effectiveness = []
    for r in rules:
        r_alerts = [a for a in alerts if a.rule_key == r.rule_key]
        r_total = len(r_alerts)
        r_fp = sum(1 for a in r_alerts if a.status == "false_positive")
        r_escalated = sum(1 for a in r_alerts if a.incident_id is not None)
        r_avg_conf = round(sum(a.confidence_score for a in r_alerts) / r_total, 1) if r_total > 0 else 0.0
        precision_pct = round(((r_total - r_fp) / r_total) * 100, 1) if r_total > 0 else 100.0
        rule_effectiveness.append({
            "rule_key": r.rule_key,
            "name": r.name,
            "severity": r.severity,
            "enabled": r.enabled,
            "alerts_triggered": r_total,
            "false_positives": r_fp,
            "escalated_to_incidents": r_escalated,
            "avg_confidence": r_avg_conf,
            "precision_percent": precision_pct,
        })

    return {
        "mtta_minutes": mtta_minutes,
        "mtta_sample_size": len(ack_deltas_min),
        "mttr_minutes": mttr_minutes,
        "mttr_sample_size": len(inc_resolve_deltas_min) if inc_resolve_deltas_min else len(alert_resolve_deltas_min),
        "false_positive_rate_percent": false_positive_rate,
        "false_positive_count": fp_count,
        "avg_detection_confidence": avg_confidence,
        "total_alerts": total_alerts,
        "alert_volume_by_severity": severity_volume,
        "alert_volume_by_status": status_volume,
        "incident_statistics": {
            "total": total_incidents,
            "resolved_or_closed": resolved_incidents,
            "resolution_rate_percent": resolution_rate,
            "by_status": inc_status_counts,
        },
        "rule_effectiveness": rule_effectiveness,
    }

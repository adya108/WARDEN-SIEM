"""Detection Rule Lifecycle Service: CRUD, Versioning, History, Feedback & Rule Testing."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models import (
    Alert,
    DetectionFeedback,
    DetectionRule,
    DetectionRuleHistory,
    DetectionRuleVersion,
    SecurityEvent,
)
from app.schemas import DetectionRuleCreate, DetectionRuleFeedbackCreate, DetectionRuleUpdate
from app.services.detection_engine import normalize_timestamp_utc


def _snapshot_rule_version(db: Session, rule: DetectionRule, actor: str, reason: str = "") -> None:
    ver = DetectionRuleVersion(
        rule_id=rule.id,
        version=rule.version,
        name=rule.name,
        description=rule.description,
        severity=rule.severity,
        event_ids=rule.event_ids,
        threshold=rule.threshold,
        time_window_minutes=rule.time_window_minutes,
        enabled=rule.enabled,
        mitre_tactic=rule.mitre_tactic,
        mitre_technique=rule.mitre_technique,
        spl_query=rule.spl_query,
        condition_keyword=rule.condition_keyword,
        modified_by=actor,
        change_reason=reason or None,
    )
    db.add(ver)


def ensure_rule_baseline_versions(db: Session) -> None:
    """Ensure every seeded/existing rule has an initial v1 version & history record."""
    rules = db.query(DetectionRule).all()
    changed = False
    for rule in rules:
        has_ver = db.query(DetectionRuleVersion).filter(DetectionRuleVersion.rule_id == rule.id).first()
        if not has_ver:
            _snapshot_rule_version(db, rule, rule.created_by or "system", "Baseline detection rule version")
            db.add(
                DetectionRuleHistory(
                    rule_id=rule.id,
                    version=rule.version,
                    action="created",
                    modified_by=rule.created_by or "system",
                    changes_summary=f"Initialized rule '{rule.rule_key}' (v{rule.version})",
                )
            )
            changed = True
    if changed:
        db.commit()


def serialize_rule_with_stats(db: Session, rule: DetectionRule) -> Dict[str, Any]:
    feedbacks = db.query(DetectionFeedback).filter(DetectionFeedback.rule_id == rule.id).all()
    reviewed_total = len(feedbacks)
    fp_count = sum(1 for f in feedbacks if f.verdict == "false_positive")
    tp_count = sum(1 for f in feedbacks if f.verdict == "true_positive")
    fp_rate = round((fp_count / reviewed_total) * 100, 2) if reviewed_total > 0 else 0.0
    total_alerts = db.query(Alert).filter(Alert.rule_key == rule.rule_key).count()

    return {
        "id": rule.id,
        "rule_key": rule.rule_key,
        "name": rule.name,
        "description": rule.description,
        "severity": rule.severity,
        "event_ids": rule.event_ids,
        "threshold": rule.threshold,
        "time_window_minutes": rule.time_window_minutes,
        "enabled": rule.enabled,
        "mitre_tactic": rule.mitre_tactic,
        "mitre_technique": rule.mitre_technique,
        "spl_query": rule.spl_query,
        "condition_keyword": rule.condition_keyword,
        "is_custom": rule.is_custom,
        "version": rule.version,
        "created_by": rule.created_by,
        "updated_by": rule.updated_by,
        "created_at": rule.created_at.isoformat() if rule.created_at else None,
        "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
        "total_alerts": total_alerts,
        "feedback_stats": {
            "reviewed_total": reviewed_total,
            "true_positives": tp_count,
            "false_positives": fp_count,
            "false_positive_rate_percent": fp_rate,
        },
    }


def list_detection_rules(db: Session) -> List[Dict[str, Any]]:
    ensure_rule_baseline_versions(db)
    rules = db.query(DetectionRule).order_by(DetectionRule.id.asc()).all()
    return [serialize_rule_with_stats(db, r) for r in rules]


def get_detection_rule_by_id(db: Session, rule_id: int) -> Dict[str, Any]:
    ensure_rule_baseline_versions(db)
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    return serialize_rule_with_stats(db, rule)


def create_detection_rule(db: Session, payload: DetectionRuleCreate, actor: str) -> Dict[str, Any]:
    if db.query(DetectionRule).filter(DetectionRule.rule_key == payload.rule_key).first():
        raise HTTPException(status_code=400, detail=f"Rule key '{payload.rule_key}' already exists")

    now = datetime.now(timezone.utc)
    rule = DetectionRule(
        rule_key=payload.rule_key,
        name=payload.name,
        description=payload.description,
        severity=payload.severity,
        event_ids=payload.event_ids,
        threshold=payload.threshold,
        time_window_minutes=payload.time_window_minutes,
        enabled=payload.enabled,
        mitre_tactic=payload.mitre_tactic,
        mitre_technique=payload.mitre_technique,
        spl_query=payload.spl_query,
        condition_keyword=payload.condition_keyword,
        is_custom=True,
        version=1,
        created_by=actor,
        updated_by=actor,
        created_at=now,
    )
    db.add(rule)
    db.flush()

    _snapshot_rule_version(db, rule, actor, payload.change_reason or "Created custom detection rule")
    db.add(
        DetectionRuleHistory(
            rule_id=rule.id,
            version=1,
            action="created",
            modified_by=actor,
            changes_summary=f"Created custom rule '{rule.name}' (Event IDs: {rule.event_ids}, threshold={rule.threshold})",
        )
    )
    db.commit()
    db.refresh(rule)
    return serialize_rule_with_stats(db, rule)


def update_detection_rule(db: Session, rule_id: int, payload: DetectionRuleUpdate, actor: str) -> Dict[str, Any]:
    ensure_rule_baseline_versions(db)
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")

    changes: List[str] = []
    update_fields = payload.model_dump(exclude_unset=True, exclude={"change_reason"})
    for field, new_val in update_fields.items():
        old_val = getattr(rule, field)
        if old_val != new_val:
            changes.append(f"{field}: {old_val!r} -> {new_val!r}")
            setattr(rule, field, new_val)

    if not changes:
        return serialize_rule_with_stats(db, rule)

    rule.version += 1
    rule.updated_by = actor
    db.flush()

    summary = "; ".join(changes)
    if payload.change_reason:
        summary = f"{summary} | Reason: {payload.change_reason}"

    _snapshot_rule_version(db, rule, actor, payload.change_reason or "Rule updated")
    db.add(
        DetectionRuleHistory(
            rule_id=rule.id,
            version=rule.version,
            action="updated",
            modified_by=actor,
            changes_summary=summary,
        )
    )
    db.commit()
    db.refresh(rule)
    return serialize_rule_with_stats(db, rule)


def toggle_detection_rule(db: Session, rule_id: int, actor: str) -> Dict[str, Any]:
    ensure_rule_baseline_versions(db)
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")

    rule.enabled = not rule.enabled
    rule.version += 1
    rule.updated_by = actor
    action = "enabled" if rule.enabled else "disabled"
    db.flush()

    _snapshot_rule_version(db, rule, actor, f"Rule {action}")
    db.add(
        DetectionRuleHistory(
            rule_id=rule.id,
            version=rule.version,
            action=action,
            modified_by=actor,
            changes_summary=f"Rule {action} by {actor}",
        )
    )
    db.commit()
    db.refresh(rule)
    return serialize_rule_with_stats(db, rule)


def get_rule_history(db: Session, rule_id: int) -> List[Dict[str, Any]]:
    ensure_rule_baseline_versions(db)
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    rows = (
        db.query(DetectionRuleHistory)
        .filter(DetectionRuleHistory.rule_id == rule_id)
        .order_by(DetectionRuleHistory.timestamp.desc(), DetectionRuleHistory.id.desc())
        .all()
    )
    return [
        {
            "id": h.id,
            "rule_id": h.rule_id,
            "version": h.version,
            "action": h.action,
            "modified_by": h.modified_by,
            "changes_summary": h.changes_summary,
            "timestamp": h.timestamp.isoformat(),
        }
        for h in rows
    ]


def get_rule_versions(db: Session, rule_id: int) -> List[Dict[str, Any]]:
    ensure_rule_baseline_versions(db)
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    rows = (
        db.query(DetectionRuleVersion)
        .filter(DetectionRuleVersion.rule_id == rule_id)
        .order_by(DetectionRuleVersion.version.desc())
        .all()
    )
    return [
        {
            "id": v.id,
            "rule_id": v.rule_id,
            "version": v.version,
            "name": v.name,
            "description": v.description,
            "severity": v.severity,
            "event_ids": v.event_ids,
            "threshold": v.threshold,
            "time_window_minutes": v.time_window_minutes,
            "enabled": v.enabled,
            "mitre_tactic": v.mitre_tactic,
            "mitre_technique": v.mitre_technique,
            "spl_query": v.spl_query,
            "condition_keyword": v.condition_keyword,
            "modified_by": v.modified_by,
            "change_reason": v.change_reason,
            "created_at": v.created_at.isoformat(),
        }
        for v in rows
    ]


def submit_rule_feedback(
    db: Session,
    rule_id: int,
    payload: DetectionRuleFeedbackCreate,
    actor: str,
) -> Dict[str, Any]:
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")

    if payload.alert_id is not None:
        alert = db.query(Alert).filter(Alert.id == payload.alert_id).first()
        if not alert:
            raise HTTPException(status_code=404, detail="Referenced alert not found")
        now = datetime.now(timezone.utc)
        if payload.verdict == "false_positive":
            alert.status = "false_positive"
            alert.false_positive_reason = payload.notes or f"Reviewed as false positive by {actor}"
            if alert.acknowledged_at is None:
                alert.acknowledged_at = now
            alert.resolved_at = now
        elif alert.status == "new":
            alert.status = "acknowledged"
            alert.acknowledged_at = now

    fb = DetectionFeedback(
        rule_id=rule.id,
        alert_id=payload.alert_id,
        verdict=payload.verdict,
        reviewer=actor,
        notes=payload.notes,
    )
    db.add(fb)
    db.add(
        DetectionRuleHistory(
            rule_id=rule.id,
            version=rule.version,
            action="feedback",
            modified_by=actor,
            changes_summary=f"Reviewed alert feedback: {payload.verdict}" + (f" ({payload.notes})" if payload.notes else ""),
        )
    )
    db.commit()
    return serialize_rule_with_stats(db, rule)


def test_detection_rule_against_events(db: Session, rule_id: int) -> Dict[str, Any]:
    """Dry-run a detection rule against stored telemetry without generating duplicate alerts."""
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")

    target_eids = set()
    for part in rule.event_ids.split(","):
        part = part.strip()
        if part.isdigit():
            target_eids.add(int(part))

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=rule.time_window_minutes)
    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.timestamp >= cutoff)
        .order_by(SecurityEvent.timestamp.desc())
        .all()
    )
    kw = (rule.condition_keyword or "").strip().lower()
    matches = []
    for ev in events:
        if target_eids and ev.event_id not in target_eids:
            continue
        blob = f"{ev.hostname} {ev.username} {ev.source_ip or ''} {ev.process_name or ''} {ev.command_line or ''} {ev.description}".lower()
        if kw and kw not in blob:
            continue
        matches.append({
            "event_uid": ev.event_uid,
            "timestamp": normalize_timestamp_utc(ev.timestamp).isoformat(),
            "event_id": ev.event_id,
            "hostname": ev.hostname,
            "username": ev.username,
            "source_ip": ev.source_ip,
            "data_source": ev.data_source,
            "description": ev.description,
        })

    return {
        "rule_key": rule.rule_key,
        "rule_name": rule.name,
        "time_window_minutes": rule.time_window_minutes,
        "threshold": rule.threshold,
        "matching_events_count": len(matches),
        "would_trigger": len(matches) >= rule.threshold,
        "sample_matches": matches[:15],
    }

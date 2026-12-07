"""Detection Rules Configuration and Engine Execution Router."""

from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import get_db
from app.models import DetectionRule, User
from app.schemas import DetectionRuleOut, DetectionRuleUpdate
from app.services.detection_engine import run_detection_engine

router = APIRouter(prefix="/api/rules", tags=["Threat Detection"])


@router.get("", response_model=List[DetectionRuleOut])
def list_rules(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return db.query(DetectionRule).order_by(DetectionRule.id.asc()).all()


@router.patch("/{rule_key}", response_model=DetectionRuleOut)
def update_rule(
    rule_key: str,
    payload: DetectionRuleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    rule = db.query(DetectionRule).filter(DetectionRule.rule_key == rule_key).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")

    if payload.threshold is not None:
        rule.threshold = payload.threshold
    if payload.time_window_minutes is not None:
        rule.time_window_minutes = payload.time_window_minutes
    if payload.enabled is not None:
        rule.enabled = payload.enabled
    if payload.severity is not None:
        rule.severity = payload.severity

    db.commit()
    db.refresh(rule)

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="DETECTION_RULE_UPDATED",
        resource_type="detection_rule",
        resource_id=rule.rule_key,
        details=f"Updated rule '{rule.rule_key}': threshold={rule.threshold}, window={rule.time_window_minutes}m, enabled={rule.enabled}",
        ip_address=request.client.host if request.client else None,
    )
    return rule


@router.post("/evaluate")
def evaluate_rules_now(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    new_alerts = run_detection_engine(db, lookback_hours=48)
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="DETECTION_SCAN_EXECUTED",
        resource_type="detection_engine",
        details=f"Manual detection scan triggered; generated {len(new_alerts)} new alert(s)",
        ip_address=request.client.host if request.client else None,
    )
    return {
        "alerts_generated": len(new_alerts),
        "alert_uids": [a.alert_uid for a in new_alerts],
    }

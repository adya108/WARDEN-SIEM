"""Detection Rule Lifecycle Management Router (Module A)."""

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import get_db
from app.models import User
from app.schemas import (
    DetectionRuleCreate,
    DetectionRuleFeedbackCreate,
    DetectionRuleUpdate,
)
from app.services.detection_rule_service import (
    create_detection_rule,
    get_detection_rule_by_id,
    get_rule_history,
    get_rule_versions,
    list_detection_rules,
    submit_rule_feedback,
    test_detection_rule_against_events,
    toggle_detection_rule,
    update_detection_rule,
)

router = APIRouter(prefix="/api/detection-rules", tags=["Detection Rule Lifecycle"])


@router.get("")
def get_all_detection_rules(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return list_detection_rules(db)


@router.get("/{rule_id}")
def get_single_detection_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_detection_rule_by_id(db, rule_id)


@router.post("", status_code=status.HTTP_201_CREATED)
def create_custom_detection_rule(
    payload: DetectionRuleCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    res = create_detection_rule(db, payload, current_user.username)
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="DETECTION_RULE_CREATED",
        resource_type="detection_rule",
        resource_id=res["rule_key"],
        details=f"Created custom detection rule '{res['name']}' (v{res['version']})",
        ip_address=request.client.host if request.client else None,
    )
    return res


@router.put("/{rule_id}")
def edit_detection_rule(
    rule_id: int,
    payload: DetectionRuleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    res = update_detection_rule(db, rule_id, payload, current_user.username)
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="DETECTION_RULE_UPDATED",
        resource_type="detection_rule",
        resource_id=res["rule_key"],
        details=f"Updated rule '{res['rule_key']}' to v{res['version']}",
        ip_address=request.client.host if request.client else None,
    )
    return res


@router.patch("/{rule_id}/toggle")
def toggle_rule_enabled(
    rule_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    res = toggle_detection_rule(db, rule_id, current_user.username)
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="DETECTION_RULE_TOGGLED",
        resource_type="detection_rule",
        resource_id=res["rule_key"],
        details=f"Toggled rule '{res['rule_key']}' enabled={res['enabled']} (v{res['version']})",
        ip_address=request.client.host if request.client else None,
    )
    return res


@router.get("/{rule_id}/history")
def list_rule_modification_history(
    rule_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_rule_history(db, rule_id)


@router.get("/{rule_id}/versions")
def list_rule_versions(
    rule_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_rule_versions(db, rule_id)


@router.post("/{rule_id}/feedback")
def add_rule_feedback(
    rule_id: int,
    payload: DetectionRuleFeedbackCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    res = submit_rule_feedback(db, rule_id, payload, current_user.username)
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="DETECTION_FEEDBACK_RECORDED",
        resource_type="detection_rule",
        resource_id=res["rule_key"],
        details=f"Recorded {payload.verdict} feedback for '{res['rule_key']}'",
        ip_address=request.client.host if request.client else None,
    )
    return res


@router.post("/{rule_id}/test")
def test_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return test_detection_rule_against_events(db, rule_id)

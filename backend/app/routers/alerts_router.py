"""Security Alerts Management and Incident Escalation Router."""

from datetime import datetime, timezone
import json
from typing import List, Optional
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import get_db
from app.models import Alert, Incident, IncidentTimeline, User
from app.schemas import AlertOut, AlertStatusUpdate, IncidentOut
from app.services.detection_engine import get_correlated_clusters
from app.services.realtime_service import publish_soc_event

router = APIRouter(prefix="/api/alerts", tags=["Security Alerts"])


def _serialize_alert(a: Alert) -> AlertOut:
    return AlertOut(
        id=a.id,
        alert_uid=a.alert_uid,
        title=a.title,
        rule_key=a.rule_key,
        severity=a.severity,
        status=a.status,
        source_ip=a.source_ip,
        username=a.username,
        hostname=a.hostname,
        description=a.description,
        recommended_steps=json.loads(a.recommended_steps or "[]"),
        evidence_event_ids=json.loads(a.evidence_event_ids or "[]"),
        data_source=a.data_source,
        confidence_score=a.confidence_score,
        correlation_group_id=a.correlation_group_id,
        detected_at=a.detected_at,
        acknowledged_at=a.acknowledged_at,
        resolved_at=a.resolved_at,
        false_positive_reason=a.false_positive_reason,
        updated_at=a.updated_at,
        incident_id=a.incident_id,
    )


@router.get("/correlations")
def list_alert_correlations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_correlated_clusters(db)


@router.get("", response_model=List[AlertOut])
def list_alerts(
    response: Response,
    severity: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    search: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=200, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Alert)
    if severity:
        query = query.filter(Alert.severity == severity.lower())
    if status_filter:
        query = query.filter(Alert.status == status_filter.lower())
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                Alert.title.ilike(pattern),
                Alert.alert_uid.ilike(pattern),
                Alert.hostname.ilike(pattern),
                Alert.username.ilike(pattern),
                Alert.source_ip.ilike(pattern),
            )
        )
    total_count = query.count()
    offset = (page - 1) * page_size
    response.headers["X-Total-Count"] = str(total_count)
    response.headers["X-Page"] = str(page)
    response.headers["X-Page-Size"] = str(page_size)
    alerts = query.order_by(Alert.detected_at.desc()).offset(offset).limit(page_size).all()
    return [_serialize_alert(a) for a in alerts]


@router.patch("/{alert_id}/status", response_model=AlertOut)
def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    old_status = alert.status
    now = datetime.now(timezone.utc)
    alert.status = payload.status
    if payload.status in ("acknowledged", "investigating") and alert.acknowledged_at is None:
        alert.acknowledged_at = now
    if payload.status in ("resolved", "false_positive"):
        if alert.acknowledged_at is None:
            alert.acknowledged_at = now
        alert.resolved_at = now
    if payload.false_positive_reason is not None:
        alert.false_positive_reason = payload.false_positive_reason
    db.commit()
    db.refresh(alert)

    publish_soc_event(
        "alert.updated",
        {
            "id": alert.id,
            "alert_uid": alert.alert_uid,
            "title": alert.title,
            "severity": alert.severity,
            "status": alert.status,
            "hostname": alert.hostname,
            "data_source": alert.data_source,
        },
        notification_id=f"alert_upd:{alert.alert_uid}:{alert.status}",
    )

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="ALERT_STATUS_UPDATED",
        resource_type="alert",
        resource_id=alert.alert_uid,
        details=f"Alert {alert.alert_uid} status changed from '{old_status}' to '{payload.status}'",
        ip_address=request.client.host if request.client else None,
    )
    return _serialize_alert(alert)


@router.post("/{alert_id}/escalate", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
def escalate_alert_to_incident(
    alert_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    if alert.incident_id:
        existing_inc = db.query(Incident).filter(Incident.id == alert.incident_id).first()
        if existing_inc:
            return IncidentOut(
                id=existing_inc.id,
                incident_uid=existing_inc.incident_uid,
                title=existing_inc.title,
                severity=existing_inc.severity,
                status=existing_inc.status,
                assigned_to=existing_inc.assigned_to,
                created_by=existing_inc.created_by,
                summary=existing_inc.summary,
                resolution_notes=existing_inc.resolution_notes,
                created_at=existing_inc.created_at,
                updated_at=existing_inc.updated_at,
                resolved_at=existing_inc.resolved_at,
                linked_alerts_count=len(existing_inc.alerts),
                notes=existing_inc.notes,
                timeline=existing_inc.timeline,
            )

    inc = Incident(
        incident_uid=f"INC-{uuid.uuid4().hex[:6].upper()}",
        title=alert.title,
        severity=alert.severity,
        status="open",
        assigned_to=current_user.username,
        created_by=current_user.username,
        summary=f"Escalated from {alert.alert_uid} ({alert.rule_key}): {alert.description}",
    )
    db.add(inc)
    db.flush()

    alert.incident_id = inc.id
    if alert.status == "new":
        alert.status = "investigating"
    if alert.acknowledged_at is None:
        alert.acknowledged_at = datetime.now(timezone.utc)

    db.add(
        IncidentTimeline(
            incident_id=inc.id,
            actor=current_user.username,
            action="Incident Escalated from Alert",
            details=f"Created from {alert.alert_uid} targeting host={alert.hostname}, user={alert.username}, src_ip={alert.source_ip}",
        )
    )
    db.commit()
    db.refresh(inc)

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="ALERT_ESCALATED_TO_INCIDENT",
        resource_type="incident",
        resource_id=inc.incident_uid,
        details=f"Escalated alert {alert.alert_uid} into incident {inc.incident_uid}",
        ip_address=request.client.host if request.client else None,
    )

    return IncidentOut(
        id=inc.id,
        incident_uid=inc.incident_uid,
        title=inc.title,
        severity=inc.severity,
        status=inc.status,
        assigned_to=inc.assigned_to,
        created_by=inc.created_by,
        summary=inc.summary,
        resolution_notes=inc.resolution_notes,
        created_at=inc.created_at,
        updated_at=inc.updated_at,
        resolved_at=inc.resolved_at,
        linked_alerts_count=len(inc.alerts),
        notes=inc.notes,
        timeline=inc.timeline,
    )

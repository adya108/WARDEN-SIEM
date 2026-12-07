"""Incident Management Router: CRUD, Notes, Timelines, and Resolution Tracking."""

from datetime import datetime, timezone
import json
from typing import List, Optional
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import get_db
from app.models import Alert, Incident, IncidentNote, IncidentTimeline, SecurityEvent, User
from app.schemas import IncidentCreate, IncidentNoteCreate, IncidentNoteOut, IncidentOut, IncidentUpdate
from app.services.realtime_service import publish_soc_event

router = APIRouter(prefix="/api/incidents", tags=["Incident Management"])


def _serialize_incident(inc: Incident) -> IncidentOut:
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
        acknowledged_at=inc.acknowledged_at,
        updated_at=inc.updated_at,
        resolved_at=inc.resolved_at,
        linked_alerts_count=len(inc.alerts),
        notes=inc.notes,
        timeline=inc.timeline,
    )


@router.get("", response_model=List[IncidentOut])
def list_incidents(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Incident)
    if status_filter:
        query = query.filter(Incident.status == status_filter.lower())
    if severity:
        query = query.filter(Incident.severity == severity.lower())
    incidents = query.order_by(Incident.created_at.desc()).all()
    return [_serialize_incident(inc) for inc in incidents]


@router.post("", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    inc = Incident(
        incident_uid=f"INC-{uuid.uuid4().hex[:6].upper()}",
        title=payload.title,
        severity=payload.severity,
        status="open",
        assigned_to=payload.assigned_to or current_user.username,
        created_by=current_user.username,
        summary=payload.summary,
    )
    db.add(inc)
    db.flush()

    if payload.alert_ids:
        alerts = db.query(Alert).filter(Alert.id.in_(payload.alert_ids)).all()
        for a in alerts:
            a.incident_id = inc.id
            if a.status == "new":
                a.status = "investigating"

    db.add(
        IncidentTimeline(
            incident_id=inc.id,
            actor=current_user.username,
            action="Incident Created",
            details=f"Severity: {payload.severity.upper()} | Linked alerts: {len(payload.alert_ids)}",
        )
    )
    db.commit()
    db.refresh(inc)

    publish_soc_event(
        "incident.created",
        {
            "id": inc.id,
            "incident_uid": inc.incident_uid,
            "title": inc.title,
            "severity": inc.severity,
            "status": inc.status,
            "assigned_to": inc.assigned_to,
        },
        notification_id=f"inc:{inc.incident_uid}",
    )

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="INCIDENT_CREATED",
        resource_type="incident",
        resource_id=inc.incident_uid,
        details=f"Created incident '{inc.title}' ({inc.severity})",
        ip_address=request.client.host if request.client else None,
    )
    return _serialize_incident(inc)


@router.patch("/{incident_id}", response_model=IncidentOut)
def update_incident(
    incident_id: int,
    payload: IncidentUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    changes = []
    if payload.severity and payload.severity != inc.severity:
        changes.append(f"severity: {inc.severity} -> {payload.severity}")
        inc.severity = payload.severity
    if payload.assigned_to is not None and payload.assigned_to != inc.assigned_to:
        changes.append(f"assignee: {inc.assigned_to or 'none'} -> {payload.assigned_to}")
        inc.assigned_to = payload.assigned_to
    if payload.resolution_notes is not None:
        inc.resolution_notes = payload.resolution_notes
    if payload.status and payload.status != inc.status:
        changes.append(f"status: {inc.status} -> {payload.status}")
        inc.status = payload.status
        now = datetime.now(timezone.utc)
        if payload.status in ("investigating", "contained") and inc.acknowledged_at is None:
            inc.acknowledged_at = now
        if payload.status in ("resolved", "closed"):
            if inc.acknowledged_at is None:
                inc.acknowledged_at = now
            inc.resolved_at = now
            for a in inc.alerts:
                a.status = "resolved"
                a.resolved_at = now

    if changes:
        db.add(
            IncidentTimeline(
                incident_id=inc.id,
                actor=current_user.username,
                action="Incident Updated",
                details="; ".join(changes),
            )
        )

    db.commit()
    db.refresh(inc)

    publish_soc_event(
        "incident.updated",
        {
            "id": inc.id,
            "incident_uid": inc.incident_uid,
            "title": inc.title,
            "severity": inc.severity,
            "status": inc.status,
            "assigned_to": inc.assigned_to,
        },
        notification_id=f"inc_upd:{inc.incident_uid}:{inc.status}:{inc.updated_at.isoformat()}",
    )

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="INCIDENT_UPDATED",
        resource_type="incident",
        resource_id=inc.incident_uid,
        details="; ".join(changes) if changes else "Updated incident metadata",
        ip_address=request.client.host if request.client else None,
    )
    return _serialize_incident(inc)


@router.post("/{incident_id}/notes", response_model=IncidentNoteOut, status_code=status.HTTP_201_CREATED)
def add_incident_note(
    incident_id: int,
    payload: IncidentNoteCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    note = IncidentNote(
        incident_id=inc.id,
        author=current_user.username,
        content=payload.content,
    )
    db.add(note)
    db.add(
        IncidentTimeline(
            incident_id=inc.id,
            actor=current_user.username,
            action="Investigation Note Added",
            details=payload.content[:140],
        )
    )
    db.commit()
    db.refresh(note)

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="INCIDENT_NOTE_ADDED",
        resource_type="incident",
        resource_id=inc.incident_uid,
        details=f"Added investigation note to {inc.incident_uid}",
        ip_address=request.client.host if request.client else None,
    )
    return note


@router.post("/{incident_id}/acknowledge", response_model=IncidentOut)
def acknowledge_incident(
    incident_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    now = datetime.now(timezone.utc)
    if inc.acknowledged_at is None:
        inc.acknowledged_at = now
    if inc.status == "open":
        inc.status = "investigating"
    if not inc.assigned_to:
        inc.assigned_to = current_user.username

    db.add(
        IncidentTimeline(
            incident_id=inc.id,
            actor=current_user.username,
            action="Incident Acknowledged",
            details=f"Acknowledged by {current_user.username} and transitioned to '{inc.status}'",
        )
    )
    db.commit()
    db.refresh(inc)

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="INCIDENT_ACKNOWLEDGED",
        resource_type="incident",
        resource_id=inc.incident_uid,
        details=f"Acknowledged incident {inc.incident_uid}",
        ip_address=request.client.host if request.client else None,
    )
    return _serialize_incident(inc)


@router.get("/{incident_id}/evidence")
def get_incident_evidence(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return linked alerts and original security events referenced during investigation."""
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    linked_alerts = inc.alerts
    ev_uids: List[str] = []
    hosts = set()
    for a in linked_alerts:
        ev_uids.extend(json.loads(a.evidence_event_ids or "[]"))
        if a.hostname:
            hosts.add(a.hostname)

    unique_uids = list(dict.fromkeys(ev_uids))
    related_events = []
    if unique_uids:
        related_events = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.event_uid.in_(unique_uids))
            .order_by(SecurityEvent.timestamp.desc())
            .all()
        )
    elif hosts:
        related_events = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.hostname.in_(list(hosts)))
            .order_by(SecurityEvent.timestamp.desc())
            .limit(15)
            .all()
        )

    return {
        "incident_uid": inc.incident_uid,
        "linked_alerts": [
            {
                "id": a.id,
                "alert_uid": a.alert_uid,
                "title": a.title,
                "rule_key": a.rule_key,
                "severity": a.severity,
                "status": a.status,
                "confidence_score": a.confidence_score,
                "hostname": a.hostname,
                "username": a.username,
                "source_ip": a.source_ip,
                "data_source": a.data_source,
                "detected_at": a.detected_at.isoformat(),
            }
            for a in linked_alerts
        ],
        "related_events": [
            {
                "event_uid": ev.event_uid,
                "timestamp": ev.timestamp.isoformat(),
                "event_id": ev.event_id,
                "source_type": ev.source_type,
                "hostname": ev.hostname,
                "username": ev.username,
                "source_ip": ev.source_ip,
                "process_name": ev.process_name,
                "command_line": ev.command_line,
                "severity": ev.severity,
                "description": ev.description,
                "data_source": ev.data_source,
            }
            for ev in related_events
        ],
    }

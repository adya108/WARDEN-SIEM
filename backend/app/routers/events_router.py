"""Security Events Monitoring, Search, Ingestion, and Attack Simulation Router."""

from datetime import datetime, timezone
import json
from typing import List, Optional
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import get_db
from app.models import SecurityEvent, User
from app.schemas import SecurityEventCreate, SecurityEventOut, SimulationScenarioRequest
from app.services.detection_engine import (
    compute_event_hash,
    normalize_timestamp_utc,
    run_detection_engine,
    simulate_attack_scenario,
    sync_endpoint_from_event,
)
from app.services.realtime_service import publish_soc_event

router = APIRouter(prefix="/api/events", tags=["Security Events"])


@router.get("", response_model=List[SecurityEventOut])
def list_security_events(
    response: Response,
    search: Optional[str] = Query(default=None, max_length=128),
    event_id: Optional[int] = Query(default=None),
    hostname: Optional[str] = Query(default=None, max_length=128),
    username: Optional[str] = Query(default=None, max_length=128),
    severity: Optional[str] = Query(default=None, max_length=32),
    source_type: Optional[str] = Query(default=None, max_length=64),
    data_source: Optional[str] = Query(default=None, max_length=32),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=100, ge=1, le=500),
    limit: Optional[int] = Query(default=None, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(SecurityEvent)
    if event_id is not None:
        query = query.filter(SecurityEvent.event_id == event_id)
    if hostname:
        query = query.filter(SecurityEvent.hostname.ilike(f"%{hostname}%"))
    if username:
        query = query.filter(SecurityEvent.username.ilike(f"%{username}%"))
    if severity:
        query = query.filter(SecurityEvent.severity == severity.lower())
    if source_type:
        query = query.filter(SecurityEvent.source_type == source_type)
    if data_source:
        query = query.filter(SecurityEvent.data_source == data_source)
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                SecurityEvent.hostname.ilike(pattern),
                SecurityEvent.username.ilike(pattern),
                SecurityEvent.source_ip.ilike(pattern),
                SecurityEvent.description.ilike(pattern),
                SecurityEvent.command_line.ilike(pattern),
                SecurityEvent.event_uid.ilike(pattern),
            )
        )
    effective_size = limit if limit is not None else page_size
    total_count = query.count()
    offset = (page - 1) * effective_size
    response.headers["X-Total-Count"] = str(total_count)
    response.headers["X-Page"] = str(page)
    response.headers["X-Page-Size"] = str(effective_size)
    return query.order_by(SecurityEvent.timestamp.desc()).offset(offset).limit(effective_size).all()


@router.post("", response_model=SecurityEventOut, status_code=status.HTTP_201_CREATED)
def ingest_security_event(
    payload: SecurityEventCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    ts = normalize_timestamp_utc(payload.timestamp)
    ev_hash = compute_event_hash(
        timestamp=ts,
        event_id=payload.event_id,
        hostname=payload.hostname,
        username=payload.username,
        source_ip=payload.source_ip,
        command_line=payload.command_line,
        description=payload.description,
    )
    existing_dup = db.query(SecurityEvent).filter(SecurityEvent.event_hash == ev_hash).first()
    if existing_dup:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Duplicate security event suppressed (matches {existing_dup.event_uid})",
        )

    raw = payload.raw_log or {
        "EventID": payload.event_id,
        "TimeCreated": ts.isoformat(),
        "Computer": payload.hostname,
        "TargetUserName": payload.username,
        "IpAddress": payload.source_ip,
        "CommandLine": payload.command_line,
        "Description": payload.description,
    }
    ev = SecurityEvent(
        event_uid=f"EVT-{uuid.uuid4().hex[:10].upper()}",
        timestamp=ts,
        event_id=payload.event_id,
        source_type=payload.source_type,
        channel=payload.channel,
        hostname=payload.hostname,
        username=payload.username,
        source_ip=payload.source_ip,
        destination_ip=payload.destination_ip,
        process_name=payload.process_name,
        command_line=payload.command_line,
        parent_process=payload.parent_process,
        logon_type=payload.logon_type,
        status=payload.status,
        severity=payload.severity,
        description=payload.description,
        raw_log=json.dumps(raw),
        data_source=payload.data_source,
        event_hash=ev_hash,
    )
    db.add(ev)
    sync_endpoint_from_event(db, ev)
    db.commit()
    db.refresh(ev)

    # Run detection engine immediately on newly ingested event
    new_alerts = run_detection_engine(db, lookback_hours=24)

    publish_soc_event(
        "security_event.created",
        {
            "event_uid": ev.event_uid,
            "event_id": ev.event_id,
            "hostname": ev.hostname,
            "username": ev.username,
            "severity": ev.severity,
            "data_source": ev.data_source,
            "command_line": ev.command_line,
            "description": ev.description,
        },
        notification_id=f"ev:{ev.event_uid}",
    )
    for al in new_alerts:
        publish_soc_event(
            "alert.created",
            {
                "id": al.id,
                "alert_uid": al.alert_uid,
                "title": al.title,
                "severity": al.severity,
                "hostname": al.hostname,
                "confidence_score": al.confidence_score,
                "data_source": al.data_source,
            },
            notification_id=f"alert:{al.alert_uid}",
        )

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="EVENT_INGESTED",
        resource_type="security_event",
        resource_id=ev.event_uid,
        details=f"Ingested Event ID {ev.event_id} for {ev.hostname} ({ev.data_source})",
        ip_address=request.client.host if request.client else None,
    )
    return ev


@router.post("/simulate")
def simulate_attack(
    payload: SimulationScenarioRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    result = simulate_attack_scenario(
        db=db,
        scenario=payload.scenario,
        hostname=payload.hostname,
        username=payload.username,
        source_ip=payload.source_ip,
    )
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="ATTACK_SIMULATION_RUN",
        resource_type="simulation",
        resource_id=payload.scenario,
        details=f"Simulated '{payload.scenario}' on {payload.hostname} ({result['events_generated']} events, {result['alerts_triggered']} alerts)",
        ip_address=request.client.host if request.client else None,
    )
    return result

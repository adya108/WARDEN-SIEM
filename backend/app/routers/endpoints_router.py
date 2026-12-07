"""Endpoint Asset Inventory & Monitoring Health Router."""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import get_db
from app.models import Alert, EndpointAsset, Incident, SecurityEvent, User
from app.schemas import EndpointAssetCreate, EndpointAssetOut, EndpointAssetUpdate
from app.services.realtime_service import publish_soc_event

router = APIRouter(prefix="/api/endpoints", tags=["Endpoint Assets"])


def _enrich_endpoint(db: Session, asset: EndpointAsset) -> EndpointAssetOut:
    ev_count = db.query(SecurityEvent).filter(SecurityEvent.hostname == asset.hostname).count()
    open_alerts = (
        db.query(Alert)
        .filter(
            Alert.hostname == asset.hostname,
            Alert.status.in_(["new", "acknowledged", "investigating"]),
        )
        .all()
    )
    inc_ids = {a.incident_id for a in open_alerts if a.incident_id is not None}
    active_inc_count = 0
    if inc_ids:
        active_inc_count = (
            db.query(Incident)
            .filter(
                Incident.id.in_(list(inc_ids)),
                Incident.status.in_(["open", "investigating", "contained"]),
            )
            .count()
        )

    return EndpointAssetOut(
        id=asset.id,
        hostname=asset.hostname,
        ip_address=asset.ip_address,
        operating_system=asset.operating_system,
        agent_version=asset.agent_version,
        sysmon_status=asset.sysmon_status,
        forwarder_status=asset.forwarder_status,
        monitoring_health=asset.monitoring_health,
        data_source=asset.data_source,
        last_seen=asset.last_seen,
        notes=asset.notes,
        created_at=asset.created_at,
        event_count=ev_count,
        open_alerts_count=len(open_alerts),
        active_incidents_count=active_inc_count,
    )


@router.get("", response_model=List[EndpointAssetOut])
def list_endpoints(
    data_source: Optional[str] = Query(default=None),
    health: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(EndpointAsset)
    if data_source:
        query = query.filter(EndpointAsset.data_source == data_source)
    if health:
        query = query.filter(EndpointAsset.monitoring_health == health.lower())
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            (EndpointAsset.hostname.ilike(pattern))
            | (EndpointAsset.ip_address.ilike(pattern))
            | (EndpointAsset.operating_system.ilike(pattern))
        )
    assets = query.order_by(EndpointAsset.last_seen.desc()).all()
    return [_enrich_endpoint(db, a) for a in assets]


@router.post("", response_model=EndpointAssetOut, status_code=status.HTTP_201_CREATED)
def register_endpoint(
    payload: EndpointAssetCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    if db.query(EndpointAsset).filter(EndpointAsset.hostname == payload.hostname).first():
        raise HTTPException(status_code=400, detail="Endpoint hostname already exists in inventory")

    asset = EndpointAsset(**payload.model_dump())
    db.add(asset)
    db.commit()
    db.refresh(asset)

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="ENDPOINT_REGISTERED",
        resource_type="endpoint_asset",
        resource_id=asset.hostname,
        details=f"Registered endpoint '{asset.hostname}' ({asset.data_source})",
        ip_address=request.client.host if request.client else None,
    )
    return _enrich_endpoint(db, asset)


@router.patch("/{endpoint_id}", response_model=EndpointAssetOut)
def update_endpoint(
    endpoint_id: int,
    payload: EndpointAssetUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    asset = db.query(EndpointAsset).filter(EndpointAsset.id == endpoint_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Endpoint asset not found")

    for field, val in payload.model_dump(exclude_unset=True).items():
        setattr(asset, field, val)
    db.commit()
    db.refresh(asset)

    publish_soc_event(
        "endpoint.status_changed",
        {
            "hostname": asset.hostname,
            "monitoring_health": asset.monitoring_health,
            "data_source": asset.data_source,
        },
        notification_id=f"ep:{asset.hostname}:{asset.monitoring_health}",
    )

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="ENDPOINT_UPDATED",
        resource_type="endpoint_asset",
        resource_id=asset.hostname,
        details=f"Updated endpoint '{asset.hostname}' monitoring metadata",
        ip_address=request.client.host if request.client else None,
    )
    return _enrich_endpoint(db, asset)


@router.get("/{hostname}/details")
def get_endpoint_details(
    hostname: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    asset = db.query(EndpointAsset).filter(EndpointAsset.hostname == hostname).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Endpoint asset not found")

    alerts = (
        db.query(Alert)
        .filter(Alert.hostname == hostname)
        .order_by(Alert.detected_at.desc())
        .limit(20)
        .all()
    )
    inc_ids = list({a.incident_id for a in alerts if a.incident_id is not None})
    incidents = db.query(Incident).filter(Incident.id.in_(inc_ids)).all() if inc_ids else []
    recent_events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.hostname == hostname)
        .order_by(SecurityEvent.timestamp.desc())
        .limit(20)
        .all()
    )

    return {
        "asset": _enrich_endpoint(db, asset),
        "alerts": [
            {
                "id": a.id,
                "alert_uid": a.alert_uid,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "confidence_score": a.confidence_score,
                "detected_at": a.detected_at.isoformat(),
                "data_source": a.data_source,
            }
            for a in alerts
        ],
        "incidents": [
            {
                "id": inc.id,
                "incident_uid": inc.incident_uid,
                "title": inc.title,
                "severity": inc.severity,
                "status": inc.status,
                "assigned_to": inc.assigned_to,
            }
            for inc in incidents
        ],
        "recent_events": [
            {
                "event_uid": ev.event_uid,
                "timestamp": ev.timestamp.isoformat(),
                "event_id": ev.event_id,
                "username": ev.username,
                "source_ip": ev.source_ip,
                "severity": ev.severity,
                "description": ev.description,
                "data_source": ev.data_source,
            }
            for ev in recent_events
        ],
    }

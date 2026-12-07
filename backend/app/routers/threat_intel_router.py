"""Threat Intelligence Router: IOC Watchlist Management & IP/Domain Reputation Lookup."""

from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import get_db
from app.models import ThreatIOC, User
from app.schemas import ReputationLookupRequest, ThreatIOCCreate, ThreatIOCOut
from app.services.threat_intel_service import ThreatIntelService

router = APIRouter(prefix="/api/threat-intel", tags=["Threat Intelligence"])


@router.get("/iocs", response_model=List[ThreatIOCOut])
def list_iocs(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return db.query(ThreatIOC).order_by(ThreatIOC.hit_count.desc(), ThreatIOC.last_seen.desc()).all()


@router.post("/iocs", response_model=ThreatIOCOut, status_code=status.HTTP_201_CREATED)
def add_ioc(
    payload: ThreatIOCCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    indicator = payload.indicator.strip().lower()
    if db.query(ThreatIOC).filter(ThreatIOC.indicator == indicator).first():
        raise HTTPException(status_code=400, detail="IOC indicator already exists")

    ioc = ThreatIOC(
        indicator=indicator,
        ioc_type=payload.ioc_type,
        threat_level=payload.threat_level,
        category=payload.category,
        source=f"Analyst ({current_user.username})",
        confidence=payload.confidence,
        description=payload.description,
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="IOC_ADDED",
        resource_type="threat_ioc",
        resource_id=indicator,
        details=f"Added {payload.ioc_type} IOC '{indicator}' ({payload.threat_level})",
        ip_address=request.client.host if request.client else None,
    )
    return ioc


@router.delete("/iocs/{ioc_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_ioc(
    ioc_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    ioc = db.query(ThreatIOC).filter(ThreatIOC.id == ioc_id).first()
    if not ioc:
        raise HTTPException(status_code=404, detail="IOC not found")
    ind = ioc.indicator
    db.delete(ioc)
    db.commit()
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="IOC_DELETED",
        resource_type="threat_ioc",
        resource_id=ind,
        details=f"Removed IOC '{ind}' from watchlist",
        ip_address=request.client.host if request.client else None,
    )


@router.post("/lookup")
def lookup_reputation(
    payload: ReputationLookupRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    svc = ThreatIntelService()
    res = svc.lookup_reputation(db, payload.indicator, payload.ioc_type)
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="THREAT_INTEL_LOOKUP",
        resource_type="threat_intel",
        resource_id=payload.indicator,
        details=f"Reputation lookup for {payload.ioc_type} '{payload.indicator}' -> {res['threat_level']}",
        ip_address=request.client.host if request.client else None,
    )
    return res

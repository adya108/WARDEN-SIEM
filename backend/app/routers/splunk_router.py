"""Splunk Cloud Integration, SPL Execution, and Live Sync Router."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import get_db
from app.models import User
from app.schemas import SplunkSearchRequest
from app.services.detection_engine import run_detection_engine
from app.services.realtime_service import publish_soc_event
from app.services.splunk_service import SPL_QUERY_LIBRARY, SplunkService

router = APIRouter(prefix="/api/splunk", tags=["Splunk SIEM"])


@router.get("/status")
def get_splunk_status(current_user: User = Depends(get_current_user)):
    return SplunkService().get_status()


@router.get("/queries")
def get_spl_queries(current_user: User = Depends(get_current_user)):
    return SPL_QUERY_LIBRARY


@router.post("/search")
def run_spl_search(
    payload: SplunkSearchRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    svc = SplunkService()
    res = svc.execute_spl_search(
        db=db,
        spl_query=payload.spl_query,
        earliest_time=payload.earliest_time,
        latest_time=payload.latest_time,
        max_results=payload.max_results,
    )
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="SPLUNK_SPL_EXECUTED",
        resource_type="splunk_search",
        details=f"Executed SPL ({res['mode']}): {payload.spl_query[:120]}",
        ip_address=request.client.host if request.client else None,
    )
    return res


@router.post("/sync")
def sync_from_splunk(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    svc = SplunkService()
    result = svc.sync_live_events(db)
    if result["synced"] > 0:
        run_detection_engine(db, lookback_hours=24)
    publish_soc_event(
        "splunk.sync_completed",
        {
            "synced": result["synced"],
            "mode": result["mode"],
            "message": result["message"],
        },
    )
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="SPLUNK_SYNC_EXECUTED",
        resource_type="splunk_sync",
        details=result["message"],
        ip_address=request.client.host if request.client else None,
    )
    return result


@router.post("/hec-test")
def test_hec_delivery(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    svc = SplunkService()
    res = svc.send_hec_event({
        "source": "warden-siem-healthcheck",
        "actor": current_user.username,
        "message": "WARDEN SIEM HEC connectivity verification event",
    })
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="SPLUNK_HEC_TEST",
        resource_type="splunk_hec",
        details=res["message"],
        ip_address=request.client.host if request.client else None,
    )
    return res

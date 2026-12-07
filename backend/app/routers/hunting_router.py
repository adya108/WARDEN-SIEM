"""Advanced Threat Hunting Workspace Router: SPL Editor, Filters, Saved Queries & History."""

from datetime import datetime, timedelta, timezone
import json
import time
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.auth import get_current_user, record_audit_log, require_roles
from app.config import get_settings
from app.database import get_db
from app.models import QueryExecutionHistory, SavedHuntingQuery, SecurityEvent, User
from app.schemas import (
    HuntingSearchRequest,
    QueryHistoryOut,
    SavedHuntingQueryCreate,
    SavedHuntingQueryOut,
)
from app.services.splunk_service import SplunkService

router = APIRouter(prefix="/api/hunting", tags=["Threat Hunting"])

TIME_RANGE_HOURS = {
    "1h": 1,
    "6h": 6,
    "24h": 24,
    "7d": 168,
    "all": None,
}


@router.get("/queries", response_model=List[SavedHuntingQueryOut])
def list_saved_queries(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(SavedHuntingQuery)
        .order_by(SavedHuntingQuery.is_template.desc(), SavedHuntingQuery.created_at.desc())
        .all()
    )


@router.post("/queries", response_model=SavedHuntingQueryOut, status_code=status.HTTP_201_CREATED)
def save_hunting_query(
    payload: SavedHuntingQueryCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    if db.query(SavedHuntingQuery).filter(SavedHuntingQuery.name == payload.name).first():
        raise HTTPException(status_code=400, detail="A hunting query with this name already exists")

    item = SavedHuntingQuery(
        name=payload.name,
        description=payload.description,
        spl_query=payload.spl_query,
        filters_json=payload.filters_json,
        created_by=current_user.username,
        is_template=False,
    )
    db.add(item)
    db.commit()
    db.refresh(item)

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="HUNTING_QUERY_SAVED",
        resource_type="hunting_query",
        resource_id=item.name,
        details=f"Saved threat hunting query '{item.name}'",
        ip_address=request.client.host if request.client else None,
    )
    return item


@router.delete("/queries/{query_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_saved_query(
    query_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    q = db.query(SavedHuntingQuery).filter(SavedHuntingQuery.id == query_id).first()
    if not q:
        raise HTTPException(status_code=404, detail="Hunting query not found")
    if q.is_template and current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Only admins can delete built-in templates")
    q_name = q.name
    db.delete(q)
    db.commit()
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="HUNTING_QUERY_DELETED",
        resource_type="hunting_query",
        resource_id=q_name,
        details=f"Deleted hunting query '{q_name}'",
        ip_address=request.client.host if request.client else None,
    )


@router.get("/history", response_model=List[QueryHistoryOut])
def get_execution_history(
    limit: int = 30,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(QueryExecutionHistory)
        .order_by(QueryExecutionHistory.executed_at.desc())
        .limit(min(limit, 100))
        .all()
    )


@router.post("/execute")
def execute_threat_hunt(
    payload: HuntingSearchRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    start_ts = time.perf_counter()
    cfg = get_settings()
    filters_meta = {
        "ip_address": payload.ip_address,
        "username": payload.username,
        "hostname": payload.hostname,
        "event_id": payload.event_id,
        "data_source": payload.data_source,
        "time_range": payload.time_range,
    }

    # If Splunk is configured and user supplied an SPL query without structured-only filters, execute against Splunk Cloud
    if cfg.splunk_configured and payload.spl_query.strip():
        splunk_res = SplunkService().execute_spl_search(
            db=db,
            spl_query=payload.spl_query,
            earliest_time=f"-{payload.time_range}" if payload.time_range != "all" else "0",
            latest_time="now",
            max_results=payload.max_results,
        )
        duration_ms = int((time.perf_counter() - start_ts) * 1000)
        results = splunk_res.get("results", [])
        mode = splunk_res.get("mode", "splunk_live")
        notice = splunk_res.get("notice", "")
    else:
        # Execute real database-backed hunt across normalized Windows/Sysmon events
        query = db.query(SecurityEvent)
        hours = TIME_RANGE_HOURS.get(payload.time_range)
        if hours is not None:
            cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
            query = query.filter(SecurityEvent.timestamp >= cutoff)
        if payload.ip_address:
            query = query.filter(
                or_(
                    SecurityEvent.source_ip.ilike(f"%{payload.ip_address.strip()}%"),
                    SecurityEvent.destination_ip.ilike(f"%{payload.ip_address.strip()}%"),
                )
            )
        if payload.username:
            query = query.filter(SecurityEvent.username.ilike(f"%{payload.username.strip()}%"))
        if payload.hostname:
            query = query.filter(SecurityEvent.hostname.ilike(f"%{payload.hostname.strip()}%"))
        if payload.event_id is not None:
            query = query.filter(SecurityEvent.event_id == payload.event_id)
        if payload.data_source:
            query = query.filter(SecurityEvent.data_source == payload.data_source)

        # Apply lightweight SPL keyword matching if user edited the SPL text box
        spl_low = payload.spl_query.lower()
        if spl_low.strip():
            # Extract simple EventCode=XXXX hint if present and event_id not explicitly filtered
            for token in spl_low.replace("(", " ").replace(")", " ").split():
                if token.startswith("eventcode=") and payload.event_id is None:
                    val = token.split("=", 1)[1].strip()
                    if val.isdigit():
                        query = query.filter(SecurityEvent.event_id == int(val))
                        break

        events = query.order_by(SecurityEvent.timestamp.desc()).limit(payload.max_results).all()
        results = []
        for ev in events:
            blob = f"{ev.event_id} {ev.hostname} {ev.username} {ev.source_ip or ''} {ev.process_name or ''} {ev.command_line or ''} {ev.description}".lower()
            if "lsass" in spl_low and "lsass" not in blob:
                continue
            if "encodedcommand" in spl_low and "-enc" not in blob and "encodedcommand" not in blob and "iex" not in blob:
                continue
            ts_utc = ev.timestamp if ev.timestamp.tzinfo else ev.timestamp.replace(tzinfo=timezone.utc)
            results.append({
                "event_uid": ev.event_uid,
                "timestamp_utc": ts_utc.astimezone(timezone.utc).isoformat(),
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
            })

        duration_ms = int((time.perf_counter() - start_ts) * 1000)
        mode = "simulated_preview"
        notice = "Executed against local telemetry store (clearly labeled SIMULATED vs SPLUNK LIVE)."

    history_entry = QueryExecutionHistory(
        query_name=payload.query_name or "Ad-Hoc Threat Hunt",
        spl_query=payload.spl_query or "(Structured Filter Hunt)",
        filters_json=json.dumps(filters_meta),
        executed_by=current_user.username,
        mode=mode,
        result_count=len(results),
        duration_ms=duration_ms,
    )
    db.add(history_entry)
    db.commit()

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="THREAT_HUNT_EXECUTED",
        resource_type="threat_hunt",
        resource_id=payload.query_name or "adhoc",
        details=f"Hunt returned {len(results)} event(s) in {duration_ms}ms ({mode})",
        ip_address=request.client.host if request.client else None,
    )

    return {
        "mode": mode,
        "splunk_connected": cfg.splunk_configured and mode == "splunk_live",
        "notice": notice,
        "duration_ms": duration_ms,
        "count": len(results),
        "results": results,
    }

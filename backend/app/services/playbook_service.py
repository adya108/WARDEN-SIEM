"""SOC Investigation Playbook Automation Service (Module C)."""

from datetime import datetime, timezone
import json
from typing import Any, Dict, List
import uuid
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models import (
    Alert,
    Incident,
    IncidentTimeline,
    Playbook,
    PlaybookExecution,
    PlaybookStepExecution,
    SecurityEvent,
)
from app.schemas import PlaybookCreate, PlaybookExecuteRequest, PlaybookStepUpdateRequest
from app.services.playbook_templates import BUILTIN_PLAYBOOKS


def ensure_builtin_playbooks(db: Session) -> None:
    if db.query(Playbook).count() > 0:
        return
    for tpl in BUILTIN_PLAYBOOKS:
        db.add(
            Playbook(
                playbook_key=tpl["playbook_key"],
                name=tpl["name"],
                description=tpl["description"],
                alert_type=tpl["alert_type"],
                severity=tpl["severity"],
                mitre_technique=tpl["mitre_technique"],
                steps_json=json.dumps(tpl["steps"]),
                recommended_next_steps=json.dumps(tpl["recommended_next_steps"]),
                is_builtin=True,
                created_by="system",
            )
        )
    db.commit()


def _serialize_playbook(pb: Playbook) -> Dict[str, Any]:
    return {
        "id": pb.id,
        "playbook_key": pb.playbook_key,
        "name": pb.name,
        "description": pb.description,
        "alert_type": pb.alert_type,
        "severity": pb.severity,
        "mitre_technique": pb.mitre_technique,
        "steps": json.loads(pb.steps_json or "[]"),
        "recommended_next_steps": json.loads(pb.recommended_next_steps or "[]"),
        "is_builtin": pb.is_builtin,
        "created_by": pb.created_by,
        "created_at": pb.created_at.isoformat(),
    }


def _serialize_execution(ex: PlaybookExecution) -> Dict[str, Any]:
    total_steps = len(ex.steps)
    done_steps = sum(1 for s in ex.steps if s.status in ("completed", "skipped"))
    progress_pct = round((done_steps / total_steps) * 100) if total_steps > 0 else 0
    return {
        "id": ex.id,
        "execution_uid": ex.execution_uid,
        "playbook_id": ex.playbook_id,
        "playbook_name": ex.playbook.name if ex.playbook else None,
        "alert_type": ex.playbook.alert_type if ex.playbook else None,
        "mitre_technique": ex.playbook.mitre_technique if ex.playbook else None,
        "recommended_next_steps": json.loads(ex.playbook.recommended_next_steps or "[]") if ex.playbook else [],
        "alert_id": ex.alert_id,
        "incident_id": ex.incident_id,
        "executed_by": ex.executed_by,
        "status": ex.status,
        "progress_percent": progress_pct,
        "completed_steps": done_steps,
        "total_steps": total_steps,
        "analyst_notes": ex.analyst_notes,
        "evidence_summary": json.loads(ex.evidence_summary_json or "[]"),
        "timeline": json.loads(ex.timeline_json or "[]"),
        "started_at": ex.started_at.isoformat(),
        "completed_at": ex.completed_at.isoformat() if ex.completed_at else None,
        "steps": [
            {
                "id": st.id,
                "step_order": st.step_order,
                "title": st.title,
                "description": st.description,
                "guidance": st.guidance,
                "status": st.status,
                "analyst_notes": st.analyst_notes,
                "completed_by": st.completed_by,
                "completed_at": st.completed_at.isoformat() if st.completed_at else None,
            }
            for st in ex.steps
        ],
    }


def list_playbooks(db: Session) -> List[Dict[str, Any]]:
    ensure_builtin_playbooks(db)
    rows = db.query(Playbook).order_by(Playbook.id.asc()).all()
    return [_serialize_playbook(r) for r in rows]


def get_playbook(db: Session, playbook_id: int) -> Dict[str, Any]:
    ensure_builtin_playbooks(db)
    pb = db.query(Playbook).filter(Playbook.id == playbook_id).first()
    if not pb:
        raise HTTPException(status_code=404, detail="Playbook not found")
    return _serialize_playbook(pb)


def create_playbook(db: Session, payload: PlaybookCreate, actor: str) -> Dict[str, Any]:
    ensure_builtin_playbooks(db)
    if db.query(Playbook).filter(Playbook.playbook_key == payload.playbook_key).first():
        raise HTTPException(status_code=400, detail="Playbook key already exists")
    pb = Playbook(
        playbook_key=payload.playbook_key,
        name=payload.name,
        description=payload.description,
        alert_type=payload.alert_type,
        severity=payload.severity,
        mitre_technique=payload.mitre_technique,
        steps_json=json.dumps([s.model_dump() for s in payload.steps]),
        recommended_next_steps=json.dumps(payload.recommended_next_steps),
        is_builtin=False,
        created_by=actor,
    )
    db.add(pb)
    db.commit()
    db.refresh(pb)
    return _serialize_playbook(pb)


def execute_playbook(
    db: Session,
    playbook_id: int,
    payload: PlaybookExecuteRequest,
    actor: str,
) -> Dict[str, Any]:
    ensure_builtin_playbooks(db)
    pb = db.query(Playbook).filter(Playbook.id == playbook_id).first()
    if not pb:
        raise HTTPException(status_code=404, detail="Playbook not found")

    alert = None
    if payload.alert_id is not None:
        alert = db.query(Alert).filter(Alert.id == payload.alert_id).first()
        if not alert:
            raise HTTPException(status_code=404, detail="Linked alert not found")

    incident = None
    if payload.incident_id is not None:
        incident = db.query(Incident).filter(Incident.id == payload.incident_id).first()
        if not incident:
            raise HTTPException(status_code=404, detail="Linked incident not found")
    elif alert and alert.incident_id:
        incident = db.query(Incident).filter(Incident.id == alert.incident_id).first()

    # Automatically collect relevant event evidence
    evidence_events: List[SecurityEvent] = []
    if alert:
        ev_uids = json.loads(alert.evidence_event_ids or "[]")
        if ev_uids:
            evidence_events = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.event_uid.in_(ev_uids))
                .order_by(SecurityEvent.timestamp.desc())
                .limit(20)
                .all()
            )
    if not evidence_events:
        # Fallback: find recent alerts matching playbook alert_type or recent matching events
        matching_alert = (
            db.query(Alert)
            .filter(Alert.rule_key == pb.alert_type)
            .order_by(Alert.detected_at.desc())
            .first()
        )
        if matching_alert:
            ev_uids = json.loads(matching_alert.evidence_event_ids or "[]")
            if ev_uids:
                evidence_events = (
                    db.query(SecurityEvent)
                    .filter(SecurityEvent.event_uid.in_(ev_uids))
                    .order_by(SecurityEvent.timestamp.desc())
                    .limit(15)
                    .all()
                )
            if not alert:
                alert = matching_alert

    evidence_summary = [
        {
            "event_uid": ev.event_uid,
            "event_id": ev.event_id,
            "hostname": ev.hostname,
            "username": ev.username,
            "source_ip": ev.source_ip,
            "severity": ev.severity,
            "data_source": ev.data_source,
            "timestamp": ev.timestamp.isoformat(),
            "description": ev.description,
        }
        for ev in evidence_events
    ]

    now_iso = datetime.now(timezone.utc).isoformat()
    initial_timeline = [
        {
            "timestamp": now_iso,
            "actor": actor,
            "action": "Playbook Execution Started",
            "details": f"Initiated '{pb.name}' with {len(evidence_summary)} auto-collected evidence event(s).",
        }
    ]

    execution = PlaybookExecution(
        execution_uid=f"PBX-{uuid.uuid4().hex[:8].upper()}",
        playbook_id=pb.id,
        alert_id=alert.id if alert else None,
        incident_id=incident.id if incident else None,
        executed_by=actor,
        status="in_progress",
        analyst_notes=payload.analyst_notes,
        evidence_summary_json=json.dumps(evidence_summary),
        timeline_json=json.dumps(initial_timeline),
    )
    db.add(execution)
    db.flush()

    steps = json.loads(pb.steps_json or "[]")
    for st in steps:
        db.add(
            PlaybookStepExecution(
                execution_id=execution.id,
                step_order=st["step_order"],
                title=st["title"],
                description=st["description"],
                guidance=st.get("guidance"),
                status="pending",
            )
        )

    if incident:
        db.add(
            IncidentTimeline(
                incident_id=incident.id,
                actor=actor,
                action="Playbook Executed",
                details=f"Started '{pb.name}' ({execution.execution_uid})",
            )
        )

    db.commit()
    db.refresh(execution)
    return _serialize_execution(execution)


def list_playbook_executions(db: Session) -> List[Dict[str, Any]]:
    rows = db.query(PlaybookExecution).order_by(PlaybookExecution.started_at.desc()).limit(50).all()
    return [_serialize_execution(ex) for ex in rows]


def get_playbook_execution(db: Session, exec_id: int) -> Dict[str, Any]:
    ex = db.query(PlaybookExecution).filter(PlaybookExecution.id == exec_id).first()
    if not ex:
        raise HTTPException(status_code=404, detail="Playbook execution not found")
    return _serialize_execution(ex)


def update_playbook_step(
    db: Session,
    step_id: int,
    payload: PlaybookStepUpdateRequest,
    actor: str,
) -> Dict[str, Any]:
    step = db.query(PlaybookStepExecution).filter(PlaybookStepExecution.id == step_id).first()
    if not step:
        raise HTTPException(status_code=404, detail="Playbook step not found")

    now = datetime.now(timezone.utc)
    step.status = payload.status
    if payload.analyst_notes is not None:
        step.analyst_notes = payload.analyst_notes
    if payload.status in ("completed", "skipped"):
        step.completed_by = actor
        step.completed_at = now

    ex = step.execution
    timeline = json.loads(ex.timeline_json or "[]")
    timeline.insert(0, {
        "timestamp": now.isoformat(),
        "actor": actor,
        "action": f"Step {step.step_order} -> {payload.status}",
        "details": step.title + (f" | Notes: {payload.analyst_notes}" if payload.analyst_notes else ""),
    })
    ex.timeline_json = json.dumps(timeline)

    if all(s.status in ("completed", "skipped") for s in ex.steps):
        ex.status = "completed"
        ex.completed_at = now

    db.commit()
    db.refresh(ex)
    return _serialize_execution(ex)

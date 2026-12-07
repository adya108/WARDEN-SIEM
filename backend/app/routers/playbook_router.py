"""SOC Investigation Playbook Automation Router (Module C)."""

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import get_db
from app.models import User
from app.schemas import PlaybookCreate, PlaybookExecuteRequest, PlaybookStepUpdateRequest
from app.services.playbook_service import (
    create_playbook,
    execute_playbook,
    get_playbook,
    get_playbook_execution,
    list_playbook_executions,
    list_playbooks,
    update_playbook_step,
)

router = APIRouter(prefix="/api/playbooks", tags=["Investigation Playbooks"])


@router.get("")
def get_all_playbooks(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return list_playbooks(db)


@router.get("/executions")
def get_all_executions(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return list_playbook_executions(db)


@router.get("/executions/{exec_id}")
def get_single_execution(
    exec_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_playbook_execution(db, exec_id)


@router.get("/{playbook_id}")
def get_single_playbook(
    playbook_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_playbook(db, playbook_id)


@router.post("", status_code=status.HTTP_201_CREATED)
def create_custom_playbook(
    payload: PlaybookCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    res = create_playbook(db, payload, current_user.username)
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="PLAYBOOK_CREATED",
        resource_type="playbook",
        resource_id=res["playbook_key"],
        details=f"Created investigation playbook '{res['name']}'",
        ip_address=request.client.host if request.client else None,
    )
    return res


@router.post("/{playbook_id}/execute", status_code=status.HTTP_201_CREATED)
def start_playbook_execution(
    playbook_id: int,
    payload: PlaybookExecuteRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    res = execute_playbook(db, playbook_id, payload, current_user.username)
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="PLAYBOOK_EXECUTION_STARTED",
        resource_type="playbook_execution",
        resource_id=res["execution_uid"],
        details=f"Started playbook '{res['playbook_name']}' ({res['execution_uid']})",
        ip_address=request.client.host if request.client else None,
    )
    return res


@router.patch("/steps/{step_id}")
def update_step_status(
    step_id: int,
    payload: PlaybookStepUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    res = update_playbook_step(db, step_id, payload, current_user.username)
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="PLAYBOOK_STEP_UPDATED",
        resource_type="playbook_execution",
        resource_id=res["execution_uid"],
        details=f"Updated step #{step_id} to '{payload.status}' in {res['execution_uid']}",
        ip_address=request.client.host if request.client else None,
    )
    return res

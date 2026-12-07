"""Attack Simulation Lab Router (Module B)."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import get_db
from app.models import User
from app.schemas import SimulationRunRequest
from app.services.simulation_service import (
    cancel_simulation_run,
    execute_controlled_simulation,
    get_simulation_detail,
    list_scenarios,
    list_simulation_history,
)

router = APIRouter(prefix="/api/simulations", tags=["Attack Simulation Lab"])


@router.get("/scenarios")
def get_scenarios(current_user: User = Depends(get_current_user)):
    return list_scenarios()


@router.get("/history")
def get_history(
    limit: int = 30,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return list_simulation_history(db, limit=limit)


@router.get("/{sim_id}")
def get_simulation(
    sim_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_simulation_detail(db, sim_id)


@router.post("/run")
def run_simulation(
    payload: SimulationRunRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    res = execute_controlled_simulation(db, payload, current_user.username)
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="SIMULATION_LAB_EXECUTED",
        resource_type="simulation_run",
        resource_id=res["simulation_uid"],
        details=f"Executed simulated scenario '{payload.scenario_key}' on {payload.hostname} ({res['events_generated_count']} events)",
        ip_address=request.client.host if request.client else None,
    )
    return res


@router.post("/{sim_id}/cancel")
def cancel_simulation(
    sim_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    res = cancel_simulation_run(db, sim_id, current_user.username)
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="SIMULATION_LAB_CANCELLED",
        resource_type="simulation_run",
        resource_id=res["simulation_uid"],
        details=f"Cancelled simulation {res['simulation_uid']}",
        ip_address=request.client.host if request.client else None,
    )
    return res

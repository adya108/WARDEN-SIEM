"""MITRE ATT&CK Enterprise Coverage & Investigation Mapping Router."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.database import get_db
from app.models import User
from app.services.mitre_service import get_mitre_matrix_data

router = APIRouter(prefix="/api/mitre", tags=["MITRE ATT&CK"])


@router.get("/matrix")
def get_mitre_matrix(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_mitre_matrix_data(db)

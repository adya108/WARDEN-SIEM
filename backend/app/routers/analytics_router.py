"""SOC Performance Analytics Router."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.database import get_db
from app.models import User
from app.services.analytics_service import compute_soc_performance_metrics

router = APIRouter(prefix="/api/analytics", tags=["SOC Analytics"])


@router.get("/performance")
def get_soc_performance(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return compute_soc_performance_metrics(db)

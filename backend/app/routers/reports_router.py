"""SOC Analytics & CSV/PDF Report Export Router."""

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.auth import get_current_user, record_audit_log
from app.database import get_db
from app.models import User
from app.services.report_service import build_report_summary, generate_csv_report, generate_pdf_report

router = APIRouter(prefix="/api/reports", tags=["Reports & Analytics"])


@router.get("/summary")
def get_report_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return build_report_summary(db)


@router.get("/export/csv")
def export_csv(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    csv_content = generate_csv_report(db)
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="REPORT_EXPORTED_CSV",
        resource_type="report",
        details="Exported SOC report in CSV format",
        ip_address=request.client.host if request.client else None,
    )
    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="warden_soc_report.csv"'},
    )


@router.get("/export/pdf")
def export_pdf(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    pdf_bytes = generate_pdf_report(db)
    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="REPORT_EXPORTED_PDF",
        resource_type="report",
        details="Exported SOC report in PDF format",
        ip_address=request.client.host if request.client else None,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="warden_soc_report.pdf"'},
    )

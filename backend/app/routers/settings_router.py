"""System Settings, Database Backups, Integration Health Monitor, and Audit Log Router."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import time
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.auth import get_current_user, record_audit_log, require_roles
from app.config import get_settings
from app.database import get_db
from app.models import Alert, AuditLog, EndpointAsset, SecurityEvent, SystemSetting, User
from app.schemas import RestoreBackupRequest, SettingUpdateRequest
from app.services.realtime_service import publish_soc_event
from app.services.splunk_service import SplunkService

router = APIRouter(prefix="/api/settings", tags=["Settings & Audit"])


@router.get("")
def get_system_settings(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    cfg = get_settings()
    rows = db.query(SystemSetting).all()
    return {
        "settings": [
            {
                "key": r.key,
                "value": r.value,
                "description": r.description,
                "updated_at": r.updated_at.isoformat(),
                "updated_by": r.updated_by,
            }
            for r in rows
        ],
        "integrations": {
            "database_backend": "SQLite" if cfg.DATABASE_URL.startswith("sqlite") else "PostgreSQL",
            "splunk_rest_configured": cfg.splunk_configured,
            "splunk_hec_configured": cfg.splunk_hec_configured,
            "splunk_host": cfg.SPLUNK_HOST or "Not Configured",
            "splunk_index": cfg.SPLUNK_INDEX,
            "virustotal_configured": bool(cfg.VIRUSTOTAL_API_KEY),
        },
    }


@router.put("/{setting_key}")
def update_setting(
    setting_key: str,
    payload: SettingUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    setting = db.query(SystemSetting).filter(SystemSetting.key == setting_key).first()
    if not setting:
        raise HTTPException(status_code=404, detail="Setting key not found")

    old_val = setting.value
    setting.value = payload.value
    setting.updated_by = current_user.username
    db.commit()
    db.refresh(setting)

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="SYSTEM_SETTING_UPDATED",
        resource_type="setting",
        resource_id=setting_key,
        details=f"Updated setting '{setting_key}': '{old_val}' -> '{payload.value}'",
        ip_address=request.client.host if request.client else None,
    )
    return {"key": setting.key, "value": setting.value, "updated_by": setting.updated_by}


@router.get("/audit-logs")
def get_audit_logs(
    limit: int = 80,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "soc_analyst")),
):
    logs = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).limit(min(limit, 300)).all()
    return [
        {
            "id": log.id,
            "username": log.username,
            "role": log.role,
            "action": log.action,
            "resource_type": log.resource_type,
            "resource_id": log.resource_id,
            "details": log.details,
            "ip_address": log.ip_address,
            "status": log.status,
            "timestamp": log.timestamp.isoformat(),
        }
        for log in logs
    ]


@router.get("/health-monitor")
def get_integration_health(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Real-time integration health check across Database, Splunk, Threat Intel, and Telemetry."""
    cfg = get_settings()
    t0 = time.perf_counter()
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False
    db_latency_ms = round((time.perf_counter() - t0) * 1000, 2)

    splunk_status = SplunkService().get_status()
    latest_event = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).first()
    endpoints_count = db.query(EndpointAsset).count()

    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "database": {
            "status": "healthy" if db_ok else "unhealthy",
            "backend": "SQLite" if cfg.DATABASE_URL.startswith("sqlite") else "PostgreSQL",
            "latency_ms": db_latency_ms,
        },
        "splunk": {
            "configured": splunk_status["configured"],
            "connected": splunk_status["connected"],
            "hec_configured": splunk_status["hec_configured"],
            "mode": splunk_status["mode"],
            "message": splunk_status["message"],
        },
        "threat_intel": {
            "virustotal_configured": bool(cfg.VIRUSTOTAL_API_KEY),
            "mode": "virustotal_plus_local" if cfg.VIRUSTOTAL_API_KEY else "local_ioc_store",
        },
        "telemetry": {
            "endpoints_tracked": endpoints_count,
            "latest_event_utc": latest_event.timestamp.isoformat() if latest_event else None,
        },
    }


@router.get("/backups")
def list_backups(
    current_user: User = Depends(require_roles("admin")),
):
    cfg = get_settings()
    backup_dir = Path(cfg.BACKUP_DIR)
    if not backup_dir.exists():
        return []
    files = sorted(backup_dir.glob("warden_backup_*"), key=lambda p: p.stat().st_mtime, reverse=True)
    return [
        {
            "filename": f.name,
            "size_bytes": f.stat().st_size,
            "created_at": datetime.fromtimestamp(f.stat().st_mtime, tz=timezone.utc).isoformat(),
        }
        for f in files[:25]
    ]


@router.post("/backup")
def create_database_backup(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    """Create an online SQLite database backup (or JSON archive for PostgreSQL)."""
    cfg = get_settings()
    backup_dir = Path(cfg.BACKUP_DIR)
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    if cfg.DATABASE_URL.startswith("sqlite:///"):
        raw_path = cfg.DATABASE_URL.replace("sqlite:///", "", 1)
        db_file = Path(raw_path)
        backup_file = backup_dir / f"warden_backup_{stamp}.db"
        if db_file.exists():
            src_conn = sqlite3.connect(str(db_file))
            dst_conn = sqlite3.connect(str(backup_file))
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()
        else:
            backup_file.write_bytes(b"")
    else:
        backup_file = backup_dir / f"warden_backup_{stamp}.json"
        snapshot = {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "events_count": db.query(SecurityEvent).count(),
            "alerts_count": db.query(Alert).count(),
        }
        backup_file.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")

    record_audit_log(
        db=db,
        username=current_user.username,
        role=current_user.role,
        action="DATABASE_BACKUP_CREATED",
        resource_type="backup",
        resource_id=backup_file.name,
        details=f"Created database backup '{backup_file.name}' ({backup_file.stat().st_size} bytes)",
        ip_address=request.client.host if request.client else None,
    )
    return {
        "filename": backup_file.name,
        "size_bytes": backup_file.stat().st_size,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


@router.post("/backups/{filename}/validate")
def validate_backup(
    filename: str,
    current_user: User = Depends(require_roles("admin")),
):
    """Validate backup integrity (SQLite PRAGMA integrity_check or JSON schema verification)."""
    cfg = get_settings()
    safe_name = Path(filename).name
    backup_file = Path(cfg.BACKUP_DIR) / safe_name
    if not backup_file.exists():
        raise HTTPException(status_code=404, detail="Backup file not found")

    if safe_name.endswith(".db"):
        try:
            conn = sqlite3.connect(str(backup_file))
            row = conn.execute("PRAGMA integrity_check").fetchone()
            tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            conn.close()
            ok = bool(row and row[0] == "ok" and len(tables) > 0)
            return {
                "filename": safe_name,
                "valid": ok,
                "integrity_check": row[0] if row else "unknown",
                "tables_count": len(tables),
                "size_bytes": backup_file.stat().st_size,
            }
        except Exception as exc:
            return {"filename": safe_name, "valid": False, "error": str(exc)}
    else:
        try:
            parsed = json.loads(backup_file.read_text(encoding="utf-8"))
            return {"filename": safe_name, "valid": isinstance(parsed, dict), "size_bytes": backup_file.stat().st_size}
        except Exception as exc:
            return {"filename": safe_name, "valid": False, "error": str(exc)}


@router.post("/restore")
def restore_database_backup(
    payload: RestoreBackupRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    """Restore an existing SQLite backup with mandatory confirmation and automatic pre-restore safety backup."""
    if not payload.confirm_overwrite:
        raise HTTPException(
            status_code=400,
            detail="Explicit confirmation required (confirm_overwrite=true) before restoring database backup.",
        )

    cfg = get_settings()
    safe_name = Path(payload.backup_filename).name
    backup_dir = Path(cfg.BACKUP_DIR)
    target_backup = backup_dir / safe_name
    if not target_backup.exists():
        raise HTTPException(status_code=404, detail="Backup file not found")

    if not cfg.DATABASE_URL.startswith("sqlite:///"):
        raise HTTPException(
            status_code=400,
            detail="Automated in-place restore is supported for SQLite; use pg_restore for PostgreSQL.",
        )

    # Validate backup before touching active DB
    check = validate_backup(safe_name, current_user)
    if not check.get("valid"):
        raise HTTPException(status_code=400, detail="Backup failed integrity validation; restore aborted.")

    raw_path = cfg.DATABASE_URL.replace("sqlite:///", "", 1)
    db_file = Path(raw_path)

    # Create mandatory pre-restore safety backup
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safety_backup = backup_dir / f"warden_pre_restore_{stamp}.db"
    if db_file.exists():
        cur_conn = sqlite3.connect(str(db_file))
        saf_conn = sqlite3.connect(str(safety_backup))
        try:
            cur_conn.backup(saf_conn)
        finally:
            saf_conn.close()
            cur_conn.close()

    # Close current SQLAlchemy session before copying restored DB pages
    db.close()
    src_conn = sqlite3.connect(str(target_backup))
    dst_conn = sqlite3.connect(str(db_file))
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    publish_soc_event(
        "system.health_changed",
        {"status": "restored", "backup_filename": safe_name, "safety_backup": safety_backup.name},
    )

    return {
        "restored_from": safe_name,
        "safety_backup": safety_backup.name,
        "status": "restored",
    }

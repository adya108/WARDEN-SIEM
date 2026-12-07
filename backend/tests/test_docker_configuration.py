"""Module E Tests: Docker Deployment Configuration & Backup/Restore Validation."""

from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent.parent.parent


def test_docker_deployment_files_exist_and_follow_security_standards():
    df_backend = (ROOT_DIR / "Dockerfile.backend").read_text(encoding="utf-8")
    assert "USER warden" in df_backend
    assert "HEALTHCHECK" in df_backend
    assert "/api/health" in df_backend

    df_frontend = (ROOT_DIR / "Dockerfile.frontend").read_text(encoding="utf-8")
    assert "npm run build" in df_frontend
    assert "nginx:1.27-alpine" in df_frontend

    nginx_conf = (ROOT_DIR / "nginx.conf").read_text(encoding="utf-8")
    assert "try_files $uri $uri/ /index.html;" in nginx_conf
    assert "location /api/ws/" in nginx_conf
    assert "proxy_pass http://backend:8000/api/" in nginx_conf

    compose = (ROOT_DIR / "docker-compose.yml").read_text(encoding="utf-8")
    assert "postgres:" in compose
    assert "backend:" in compose
    assert "frontend:" in compose
    assert "warden_pgdata" in compose
    assert "warden_backups" in compose
    # Splunk must remain an external integration, not a local Docker service
    assert "image: splunk/" not in compose


def test_backup_validation_and_restore_requires_confirmation(client, admin_headers):
    bkp = client.post("/api/settings/backup", headers=admin_headers)
    assert bkp.status_code == 200
    filename = bkp.json()["filename"]

    val = client.post(f"/api/settings/backups/{filename}/validate", headers=admin_headers)
    assert val.status_code == 200
    assert val.json()["valid"] is True

    # Restore without explicit confirm_overwrite=true must fail safely
    denied = client.post(
        "/api/settings/restore",
        headers=admin_headers,
        json={"backup_filename": filename, "confirm_overwrite": False},
    )
    assert denied.status_code == 400

    # Restore with explicit confirmation creates pre-restore safety backup
    ok = client.post(
        "/api/settings/restore",
        headers=admin_headers,
        json={"backup_filename": filename, "confirm_overwrite": True},
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "restored"
    assert ok.json()["safety_backup"].startswith("warden_pre_restore_")

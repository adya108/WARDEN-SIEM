# WARDEN Deployment Overview

WARDEN ships with a production-ready multi-container stack:
- **`postgres`**: PostgreSQL 16 database with persistent `warden_pgdata` volume and `pg_isready` health checks.
- **`backend`**: Non-root Python FastAPI + Uvicorn container running Alembic-compatible schema initialization, REST API, WebSocket real-time hub, and backup/restore management (`warden_backups` volume).
- **`frontend`**: Multi-stage React + Vite build served by Nginx (`nginx.conf`) with SPA fallback and `/api/` + `/api/ws/` reverse proxy.

> **External SIEM Note:** Splunk Cloud is an external SaaS/SIEM integration configured via environment variables (`SPLUNK_HOST`, `SPLUNK_TOKEN`, `SPLUNK_HEC_URL`, `SPLUNK_HEC_TOKEN`) and is never bundled inside Docker Compose.

## Quick Commands
```powershell
Copy-Item backend\.env.example backend\.env
docker compose up -d --build
docker compose ps
```
Access the WARDEN SOC Console at `http://localhost:3000`.

# Production Deployment Guide — WARDEN SIEM

## 1. Security Hardening Checklist
- Set `APP_ENV=production` and `SEED_DEMO_DATA=false` (after creating an admin account) in `backend/.env`.
- Generate a unique 64-character `JWT_SECRET_KEY` and strong `POSTGRES_PASSWORD`.
- Terminate TLS/HTTPS in front of Nginx (`443` → `frontend:80`) using a reverse proxy or cloud load balancer.
- Keep `VIRUSTOTAL_API_KEY`, `SPLUNK_TOKEN`, and `SPLUNK_HEC_TOKEN` strictly inside server environment variables.
- Ensure `SPLUNK_VERIFY_SSL=true` in production.

## 2. Container Architecture
- `Dockerfile.backend`: Runs as non-root Linux user `warden`, exposes port `8000`, and includes a `/api/health` Docker `HEALTHCHECK`.
- `Dockerfile.frontend`: Compiles the React + Vite bundle and serves it from `nginx:1.27-alpine` using `nginx.conf` (SPA fallback + `/api/` & `/api/ws/` WebSocket proxy).
- `docker-compose.yml`: Isolates `postgres`, `backend`, and `frontend` on `warden_net` with `restart: unless-stopped` and persistent `warden_pgdata` & `warden_backups` volumes.

## 3. Database Migrations with Alembic
When upgrading WARDEN schemas on PostgreSQL:
```powershell
docker compose exec backend alembic upgrade head
```
For SQLite local development, `backend/app/database.py` also runs `ensure_schema_columns` on startup.

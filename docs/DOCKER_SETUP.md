# Docker Setup Guide (Windows 11 + Docker Desktop)

## Prerequisites
1. Install **Docker Desktop for Windows** (with WSL 2 backend enabled).
2. Ensure ports `3000`, `8000` are available on localhost.

## Step 1: Configure Environment Variables
```powershell
cd C:\Users\<YOUR_USER>\OneDrive\Desktop\WARDEN
Copy-Item backend\.env.example backend\.env
```
Edit `backend\.env` and set a strong `JWT_SECRET_KEY`. Optionally provide external **Splunk Cloud** credentials (`SPLUNK_HOST`, `SPLUNK_TOKEN`, `SPLUNK_HEC_URL`, `SPLUNK_HEC_TOKEN`) and `VIRUSTOTAL_API_KEY`.

> **Note:** Splunk Cloud is an external SIEM integration and is never deployed inside Docker Compose.

## Step 2: Build and Start the Stack
```powershell
docker compose up -d --build
```
Verify container health:
```powershell
docker compose ps
```
All three services (`warden-postgres`, `warden-backend`, `warden-frontend`) should report `healthy`.

## Step 3: Run Alembic Migrations (PostgreSQL)
```powershell
docker compose exec backend alembic upgrade head
```

## Step 4: Access WARDEN
- **WARDEN Web UI (Nginx)**: `http://localhost:3000`
- **FastAPI Swagger Docs**: `http://localhost:8000/docs`
- **WebSocket Endpoint**: `ws://localhost:3000/api/ws/soc?token=<JWT>`

## Stopping & Cleaning Up
```powershell
docker compose down          # Preserves warden_pgdata and warden_backups volumes
docker compose down -v       # Destroys persistent volumes (use with caution)
```

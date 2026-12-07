# Backup & Recovery Guide — WARDEN SIEM

## 1. Persistent Storage Locations
- **Docker PostgreSQL Volume**: `warden_pgdata` (`/var/lib/postgresql/data`)
- **Docker Backup Volume**: `warden_backups` (`/app/backups`)
- **Local SQLite Development**: `backend/warden_siem.db` and `backend/backups/`

## 2. Creating & Validating Backups (UI or API)
1. Sign in as **Admin** and navigate to **Settings → Database Backup Manager**.
2. Click **Create Backup Now** (`POST /api/settings/backup`).
   - On SQLite, WARDEN uses `sqlite3.Connection.backup()` for an online, consistent snapshot (`warden_backup_YYYYMMDD_HHMMSS.db`).
3. Click **Validate** (`POST /api/settings/backups/{filename}/validate`) to run `PRAGMA integrity_check` and verify table presence before relying on any backup.

## 3. Restoring a SQLite Backup Safely
1. Click **Restore** in the UI or call `POST /api/settings/restore` with:
   ```json
   {
     "backup_filename": "warden_backup_20261207_040000.db",
     "confirm_overwrite": true
   }
   ```
2. WARDEN enforces `confirm_overwrite: true`, validates backup integrity first, and automatically writes a pre-restore safety snapshot (`warden_pre_restore_*.db`) before restoring.

## 4. PostgreSQL Backup & Restore (Docker Compose)
**Backup:**
```powershell
docker compose exec postgres pg_dump -U warden_user -d warden_siem -F c -f /tmp/warden.dump
docker cp warden-postgres:/tmp/warden.dump .\warden_pg_backup.dump
```
**Restore:**
```powershell
docker cp .\warden_pg_backup.dump warden-postgres:/tmp/warden.dump
docker compose exec postgres pg_restore -U warden_user -d warden_siem --clean --if-exists /tmp/warden.dump
```

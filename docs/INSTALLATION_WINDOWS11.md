# Installation & Configuration Guide (Windows 11)

## Prerequisites

1. **Python 3.11 or 3.12** — Download from [python.org](https://www.python.org/downloads/windows/) (check *"Add Python to PATH"* during installation).
2. **Node.js 20 LTS** — Download from [nodejs.org](https://nodejs.org/) (includes `npm`).
3. *(Optional)* **PostgreSQL 16** for production database storage.
4. *(Optional)* **Splunk Cloud** trial/instance & **Splunk Universal Forwarder** for live endpoint ingestion.

---

## Step 1: Clone / Open Project Directory
```powershell
cd C:\Users\<YOUR_USER>\OneDrive\Desktop\WARDEN
```

## Step 2: Configure & Start the FastAPI Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `backend\.env` to set a strong `JWT_SECRET_KEY`, and optionally configure `SPLUNK_HOST` / `VIRUSTOTAL_API_KEY`.

Start the backend API server:
```powershell
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Verify API health:
```powershell
Invoke-RestMethod http://localhost:8000/api/health
```

## Step 3: Configure & Start the React Frontend
Open a second PowerShell terminal:
```powershell
cd C:\Users\<YOUR_USER>\OneDrive\Desktop\WARDEN\frontend
npm install
Copy-Item .env.example .env
npm run dev
```

Open your browser to `http://localhost:5173`.

## Step 4: Switching from SQLite to PostgreSQL
1. Create a database `warden_siem` and user `warden_user` in PostgreSQL.
2. Update `backend\.env`:
   ```env
   DATABASE_URL=postgresql+psycopg2://warden_user:YOUR_STRONG_PASSWORD@localhost:5432/warden_siem
   ```
3. Restart `uvicorn app.main:app` — SQLAlchemy automatically creates all tables and seeds the 7 detection rules.

# WARDEN SIEM
**Windows Activity & Real-time Detection Engine**

![Stack](https://img.shields.io/badge/Stack-FastAPI%20%7C%20React%20%7C%20Splunk%20%7C%20PostgreSQL%20%7C%20Docker-00f0ff?style=flat-square)
![Telemetry](https://img.shields.io/badge/Telemetry-Windows%20Security%20%26%20Sysmon-3b82f6?style=flat-square)
![Auth](https://img.shields.io/badge/Security-JWT%20%7C%20bcrypt%20%7C%20RBAC%20%7C%20WebSockets-10b981?style=flat-square)

**WARDEN (Windows Activity & Real-time Detection Engine)** is a practical, dual-mode Security Information and Event Management (SIEM) Threat Detection, Alerting, Playbook Automation, and Incident Response platform built for SOC analysts. It can run **live against real Windows endpoints** (via **Splunk Cloud REST/HEC** or direct **`POST /api/events`** log streaming + **VirusTotal v3** threat intel + **WebSocket** alerts) **and out-of-the-box in safe Simulation/Demo Mode**, built with **Python FastAPI**, **PostgreSQL/SQLite**, and **React.js + Tailwind CSS + Recharts**.

---

## Key Capabilities

- **SOC Operations Dashboard**: Real-time KPIs, hourly event trend charts, threat severity distribution pie chart, recent alerts, active incidents, and monitored Windows endpoint status.
- **Security Log Explorer**: Search and filter Windows Event IDs (`4624`, `4625`, `4672`, `4688`, `4720`, `4732`, `4771`, `4776`), PowerShell ScriptBlock (`4104`), and Sysmon (`1`, `10`) telemetry with raw JSON inspection.
- **Configurable Threat Detection Engine** (7 Rules with adjustable thresholds & time windows):
  1. Brute-Force Login Attempts (`4625`)
  2. Multiple Failed Authentication Attempts (`4625`, `4771`, `4776`)
  3. Suspicious PowerShell Execution (`4104`, `4688`, Sysmon `1`)
  4. Privilege Escalation Indicators (`4672`, `4728`, `4732`, Sysmon `10`)
  5. Unauthorized Account Creation (`4720`)
  6. Suspicious User Login Activity (`4624` external RDP / IOC match / off-hours)
  7. Repeated Authentication Failures Followed by Success (`4625` × N → `4624`)
- **Splunk Cloud Integration & SPL Console**: Executes live Splunk REST API searches, syncs events, tests HEC delivery, and provides ready-to-deploy `inputs.conf`, `props.conf`, `savedsearches.conf`, and `spl_queries.spl`.
- **Transparent Demo / Live Separation**: Works out-of-the-box in **Demo Mode** using synthetic Windows/Sysmon events (`SIMULATED` badge) when Splunk Cloud credentials are not configured, and clearly switches to `SPLUNK CLOUD LIVE` when connected.
- **Alert & Incident Management**: Alert triage with confidence scoring, multi-stage alert correlation chains, recommended SOC investigation steps, incident acknowledgement/escalation/resolution, linked evidence events, investigation notes, and chronological timelines.
- **MITRE ATT&CK Enterprise Matrix**: Dedicated ATT&CK dashboard mapping all 7 rules across Tactics & Techniques (`T1110.001`, `T1110.003`, `T1059.001`, `T1003.001`, `T1068`, `T1136.001`, `T1078`, `T1110`) with live rule coverage & remediation guidance.
- **Proactive Threat Hunting Workspace**: SPL query editor, reusable hunt templates, IP/username/hostname/Event ID/time-range filtering, saved custom hunts, and persistent execution history.
- **Endpoint Asset Management**: Inventory tracking OS, IP, Sysmon/UF health, last-seen UTC timestamps, associated alerts/incidents, and live vs simulated endpoint provenance.
- **SOC Performance Analytics & Executive Reporting**: Real DB-computed MTTA, MTTR, False-Positive Rate, Average Detection Confidence, Rule Effectiveness, plus downloadable **CSV** and **PDF** SOC reports.
- **Threat Intelligence Module**: IOC watchlist + IP/Domain reputation lookups with optional server-side VirusTotal v3 integration (`VIRUSTOTAL_API_KEY`).
- **Detection Rule Lifecycle Management**: Create custom rules, edit thresholds/windows, toggle active state, browse rule version snapshots & modification history, dry-run test rules, and track reviewed true-positive vs false-positive feedback rates.
- **Controlled Attack Simulation Lab**: Execute 5 safe, labeled synthetic attack scenarios (`brute_force_login`, `suspicious_powershell`, `unauthorized_account_creation`, `suspicious_remote_login`, `privilege_activity`) with 9-step workflow tracking, rate limiting, and cancellation support.
- **SOC Investigation Playbook Automation**: 7 analyst-approved step-by-step investigation playbooks with automatic evidence collection, checklist progress, analyst notes, and incident linking (strictly non-destructive).
- **Real-Time WebSocket SOC Monitoring**: Authenticated `WS /api/ws/soc` streaming live alert notifications, new events, endpoint health changes, incident updates, Splunk sync status, heartbeat, auto-reconnect, and RBAC payload sanitization.
- **Docker & PostgreSQL Production Readiness**: Multi-stage `Dockerfile.frontend` (Nginx), non-root `Dockerfile.backend`, `docker-compose.yml` (PostgreSQL + Backend + Frontend), Alembic migrations, and validated backup/restore workflows.
- **Security & Reliability Controls**: `bcrypt` password hashing, JWT access + refresh tokens, login rate limiting, RBAC (`admin`, `soc_analyst`, `viewer`), duplicate event SHA-256 prevention, UTC normalization, API pagination headers, online SQLite database backups & safe restoration, integration health monitoring, and immutable security audit logs.

---

## System Architecture

```text
Windows Endpoint (Security Event Logs + Sysmon + PowerShell Logs)
        │
        ▼
Splunk Universal Forwarder (splunk/inputs.conf)
        │
        ▼
Splunk Cloud SIEM (Index: windows_security | SPL Correlation)
        │  (REST API / HEC)
        ▼
Python FastAPI Backend (Detection Engine, SQLAlchemy, RBAC, Reports, Threat Intel)
        │  (REST + JWT)
        ▼
React.js + Vite + Tailwind + Recharts + WebSockets SOC Dashboard (WARDEN)
```

---

## Quick Start on Windows 11

> Detailed instructions are in [docs/INSTALLATION_WINDOWS11.md](docs/INSTALLATION_WINDOWS11.md).

### 1. Backend (FastAPI)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload --port 8000
```
API docs available at: `http://localhost:8000/docs`

### 2. Frontend (React + Vite)
```powershell
cd frontend
npm install
Copy-Item .env.example .env
npm run dev
```
Open SOC Console: `http://localhost:5173`

### 3. Demo Lab Credentials (Local Development Only)
| Role | Username | Password |
| :--- | :--- | :--- |
| **Admin** | `admin` | `WardenAdmin#2026` |
| **SOC Analyst** | `analyst` | `WardenAnalyst#2026` |
| **Viewer (Read-Only)** | `viewer` | `WardenViewer#2026` |

---

## Screenshots

### SOC Operations Dashboard
![SOC Dashboard Overview](docs/screenshots/01_dashboard_overview.png)

### Controlled Attack Simulation Lab
![Attack Simulation Lab](docs/screenshots/02_attack_simulation_lab.png)

### MITRE ATT&CK Enterprise Coverage
![MITRE ATT&CK Coverage](docs/screenshots/03_mitre_attack_coverage.png)

### Analyst-Approved Investigation Playbooks
![SOC Investigation Playbooks](docs/screenshots/04_soc_playbooks.png)

### Alert Management & Correlation Engine
![Security Alerts and Correlation](docs/screenshots/05_security_alerts_correlation.png)

### SOC Performance Analytics & Reporting
![SOC Reports and Threat Analytics](docs/screenshots/06_reports_and_analytics.png)

---

## Simulation Mode vs. Live Mode

WARDEN works **both as an instant SOC demo/simulation lab and as a live monitoring engine**:
- **Simulation / Demo Mode (Default):** Starts immediately with realistic synthetic Windows/Sysmon telemetry and a Controlled Attack Simulation Lab (`SIMULATED` label) — zero external dependencies required.
- **Live Mode:** Connects to **Splunk Cloud REST API & HEC** (`SPLUNK_HOST`, `SPLUNK_TOKEN`), ingests live Windows telemetry directly via **`POST /api/events`**, streams alerts over **WebSockets**, and queries **live VirusTotal v3** threat intelligence (`VIRUSTOTAL_API_KEY`).

> See the step-by-step live setup & PowerShell log-forwarding guide in **[docs/LIVE_VS_SIMULATION_GUIDE.md](docs/LIVE_VS_SIMULATION_GUIDE.md)**.

---

## Documentation Index

- [Live vs. Simulation Mode Guide (How to Run Live)](docs/LIVE_VS_SIMULATION_GUIDE.md)
- [User Manual](docs/USER_MANUAL.md)
- [Architecture Documentation](docs/ARCHITECTURE.md)
- [API Reference](docs/API_REFERENCE.md)
- [Windows 11 Installation & PostgreSQL Guide](docs/INSTALLATION_WINDOWS11.md)
- [Docker Setup Guide](docs/DOCKER_SETUP.md)
- [Production Deployment Guide](docs/PRODUCTION_DEPLOYMENT.md)
- [Backup & Recovery Guide](docs/BACKUP_RESTORE.md)
- [Splunk Cloud & Universal Forwarder Setup](docs/SPLUNK_SETUP.md)
- [Testing & Detection Validation Guide](docs/TESTING_VALIDATION.md)
- [Demo & Portfolio Walkthrough Script](docs/DEMO_WALKTHROUGH.md)

# WARDEN SIEM — Complete User Manual

**WARDEN (Windows Activity & Real-time Detection Engine)** is a SIEM-based Threat Detection, Alerting, Investigation, and Incident Response platform for Security Operations Center (SOC) analysts monitoring Windows endpoints.

---

## 1. Accessing WARDEN & Logging In

- **Docker Compose URL**: `http://localhost:3000`
- **Local Vite Dev URL**: `http://localhost:5173`
- **Swagger API Docs**: `http://localhost:8000/docs`

### Default Demo Lab Accounts & RBAC Roles

| Role | Username | Password | Allowed Actions |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `WardenAdmin#2026` | Full platform access: user provisioning, system settings, database backup/validation/restore, all analyst operations |
| **SOC Analyst** | `analyst` | `WardenAnalyst#2026` | Run simulations, manage detection rules & feedback, execute playbooks, hunt threats, triage alerts, manage incidents, manage IOCs, sync Splunk |
| **Viewer** | `viewer` | `WardenViewer#2026` | Read-only monitoring across dashboards, events, MITRE, alerts, incidents, and reports (sensitive command-line telemetry is redacted over WebSockets) |

> **Security Note:** Login is rate-limited to **5 failed attempts per 60 seconds** per username/IP (`HTTP 429`). Sessions issue short-lived JWT access tokens with automatic refresh token rotation.

---

## 2. Understanding the Top Status Bar

- **WebSocket Stream Indicator**:
  - `WS: LIVE` — WebSocket connected and Splunk Cloud live integration is active.
  - `WS: SIMULATED` — WebSocket connected while operating in synthetic demo mode.
  - `WS: DISCONNECTED` — WebSocket disconnected (auto-reconnects automatically).
- **Telemetry Provenance Badge**:
  - `DEMO / SIMULATED DATA` — Splunk Cloud credentials are not configured; events/alerts are synthetic (`SIMULATED`).
  - `SPLUNK CLOUD LIVE` — Connected to Splunk Cloud REST API (`SPLUNK LIVE`).
- **Notifications Bell**: Displays real-time WebSocket events and active `new` alerts with unread counters and one-click **Mark read**.
- **Analyst Profile Menu**: Displays active username, role, and **Sign Out**.

---

## 3. Module-by-Module User Guide (All 14 Views)

### 3.1 Dashboard
- Displays 6 KPI cards: **Security Events**, **Critical / High Alerts**, **Active Incidents**, **Failed Logins (4625)**, **Successful Logins**, and **Suspicious Events**.
- Visualizes **Security Event & Attack Trends** (24h area chart) and **Threat Severity Distribution** (donut chart).
- Lists **Recent Security Alerts** (with one-click **Escalate**), **Latest Incidents**, **Endpoint Monitoring Status**, and **Threat Detection Statistics**.
- Includes quick demo buttons (**Simulate PowerShell Attack**, **Simulate Brute-Force Compromise**) and auto-refreshes when real-time WebSocket events arrive.

### 3.2 Security Events
- Search and filter ingested telemetry by free-text query, **Event ID** (e.g., `4625`, `4624`, `4672`, `4720`, `4732`, `4104`, `1`, `10`), **Severity**, **Channel** (`WindowsSecurity`, `Sysmon`, `PowerShell`), and **Data Source**.
- Click **Raw** on any row to inspect full command lines, parent/child process lineage, and raw telemetry JSON.
- Analysts can ingest custom test events (**Ingest Custom Event**, with automatic SHA-256 duplicate suppression) or run quick scenario simulations (**Simulate Attack Scenario**).

### 3.3 Threat Detection
- View the 7 core detection rules, MITRE ATT&CK tags, and Event ID mappings.
- Adjust **Threshold**, **Window (min)**, and **Enabled/Disabled** state, then click **Save** or **Run Detection Scan Now**.
- Use the **Splunk SPL Console** at the bottom to test SPL queries (clicks **SPL** on any rule to load its query).

### 3.4 Rule Lifecycle
- **Create Custom Rule**: Define `rule_key`, `name`, `description`, `severity`, `event_ids`, `threshold`, `time_window_minutes`, MITRE mapping, optional `condition_keyword`, and `spl_query`.
- **Edit & Toggle**: Every edit or enable/disable toggle increments the rule `version` (`v1`, `v2`, ...) and writes a snapshot to **Rule Version History** plus an entry in the **Modification Timeline** recording who changed what and why.
- **Test**: Click **Test** to dry-run a rule against stored telemetry without creating duplicate alerts.
- **Analyst Feedback**: Click **Mark True Positive** or **Mark False Positive** to compute the **Reviewed FP Rate** strictly from reviewed alerts.

### 3.5 Attack Simulation
- Controlled lab for testing 5 synthetic scenarios without touching real endpoints:
  1. **Brute-Force Login Simulation** (`4625`)
  2. **Suspicious PowerShell Simulation** (`4688`, `4104`)
  3. **Unauthorized Account Creation Simulation** (`4720`)
  4. **Suspicious Remote Login Simulation** (`4624` LogonType 10)
  5. **Privilege-Related Activity Simulation** (benign `SYSTEM` `4672` + suspicious `4732`)
- Configure lab hostname, target username, and simulated source IP, then click **Run Simulation** (rate-limited to 8 runs/minute).
- Inspect the **9-Step Simulation Workflow**, generated `SIMULATED` events, triggered alerts, MITRE mapping, and **Simulation Execution History**.

### 3.6 Playbooks
- Browse 7 analyst-approved investigation playbooks (e.g., **Brute-force Login Investigation Playbook**, **Suspicious PowerShell Execution Playbook**).
- Select an alert (or auto-match recent alerts) and click **Execute Playbook**.
- WARDEN automatically collects matching `SecurityEvent` evidence, creates a step-by-step checklist, and tracks analyst notes and progress without performing destructive host actions.

### 3.7 MITRE ATT&CK
- Displays **MITRE ATT&CK Enterprise** tactic coverage (`Credential Access`, `Execution`, `Privilege Escalation`, `Persistence`, `Initial Access`).
- Click any tactic card to filter techniques, or select a technique (`T1110.001`, `T1059.001`, `T1003.001`, etc.) to view data sources, covering detection rules, live alert hits, and SOC investigation recommendations.

### 3.8 Threat Hunting
- Write SPL hunts or click any built-in template under **Templates & Saved Hunts**.
- Apply structured filters (**Source/Dest IP**, **Username**, **Hostname**, **Event ID**, **All Sources**, **Time Range**) and click **Run Threat Hunt**.
- Save custom hunts (**Save Current Query**) and audit past runs in **Execution History**.

### 3.9 Security Alerts
- Triage alerts with **Severity**, **Confidence Score (35–99%)**, **Correlation Group ID**, **Recommended Investigation Steps**, and **Correlated Event IDs**.
- Switch to **Correlated Chains** to inspect multi-stage attacks grouped by shared external IP or `(username, hostname)`.
- Change status (`New`, `Acknowledged`, `Investigating`, `Resolved`, `False Positive`) or click **Create Incident from Alert**.

### 3.10 Incident Management
- Create incidents manually (**New Incident**) or via alert escalation.
- Click **Acknowledge** (records `acknowledged_at` for MTTA), adjust **Severity** / **Status** / **Assignee**, add **Investigation Notes**, inspect the **Incident Timeline**, and review auto-linked **Linked Alerts** and **Related Security Events**.
- Click **Mark Resolved** with resolution notes (records `resolved_at` for MTTR and resolves linked alerts).

### 3.11 Endpoint Assets
- Tracks monitored Windows hosts (`hostname`, `ip_address`, `operating_system`, `agent_version`, `monitoring_health`, `last_seen`, and `SIMULATED` vs `SPLUNK LIVE` provenance).
- Click any host to view **Associated Alerts** and **Linked Incidents**, or update health status (`healthy`, `degraded`, `critical`, `offline`).

### 3.12 Threat Intelligence
- Run **IP & Domain Reputation Lookup** (uses backend `VIRUSTOTAL_API_KEY` when configured, or local IOC store & heuristics).
- Add/remove tracked IOCs (`ip`, `domain`, `hash`) in **Tracked Indicators of Compromise**.

### 3.13 Reports
- Displays **SOC Performance & Detection Effectiveness Analytics** calculated strictly from database records:
  - **Mean Time to Acknowledge (MTTA)**
  - **Mean Time to Resolve (MTTR)**
  - **False-Positive Rate**
  - **Avg Detection Confidence**
  - **Incident Resolution Rate** & **Rule Effectiveness** table
- Displays **Failed Login Analysis (Event ID 4625)** and **Detection Rule Trigger Distribution**.
- Click **Export CSV** or **Export PDF Report** to download formatted reports.

### 3.14 Settings
- **Splunk Cloud SIEM Integration**: View connection status, click **Sync Splunk Events**, or **Test HEC Delivery**.
- **Integration Health Monitor**: Live DB latency check, Splunk mode, and tracked endpoints count.
- **Database Backup Manager** *(Admin only)*: Click **Create Backup Now**, **Validate** (`PRAGMA integrity_check`), or **Restore** (requires confirmation and creates an automatic pre-restore safety backup).
- **Provision SOC User** *(Admin only)* & **Security Audit Log** *(Admin / SOC Analyst)*.

---

## 4. Troubleshooting Quick Tips
- **PostgreSQL `docker compose` startup fails after a previous partial crash:** Run `docker compose down -v` and `docker compose up -d --build`.
- **`HTTP 429` on Login:** Wait 60 seconds after 5 consecutive failed password attempts.
- **PowerShell `Activate.ps1` blocked on Windows 11:** Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

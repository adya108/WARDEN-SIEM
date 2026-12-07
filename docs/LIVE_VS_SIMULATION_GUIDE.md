# WARDEN: Simulation Mode vs. Live Mode Guide

> **Quick Answer:** WARDEN is **not just a simulation tool**. It supports **both**:
> 1. **Simulation / Demo Mode (Default Out-of-the-Box)** — runs immediately with synthetic Windows Security & Sysmon logs and an Attack Simulation Lab so anyone can test and demo the platform without needing a Splunk Enterprise/Cloud license.
> 2. **Live Mode** — connects to **live Splunk Cloud** (REST API & HEC), accepts **real-time event ingestion (`POST /api/events`)** from live Windows hosts/collectors, and queries **live VirusTotal v3** threat intelligence.

---

## 1. Mode Comparison at a Glance

| Capability | Simulation / Demo Mode | Live Mode |
| :--- | :--- | :--- |
| **How it activates** | Automatic when `SPLUNK_HOST` is empty in `backend/.env` | Configured via `backend/.env` credentials or live API ingestion |
| **Telemetry Source** | Seeded synthetic events + Attack Simulation Lab (`SIMULATED` badge) | Real Windows Security & Sysmon events from Splunk Cloud (`splunk_live`) or live `POST /api/events` stream |
| **Detection Engine** | Evaluates all 7 core + custom rules on synthetic events | Evaluates the exact same detection rules & correlation engine on live events |
| **SPL Threat Hunting** | Runs a `simulated_preview` filter over local DB events | Runs real `oneshot` SPL queries against Splunk Cloud `/services/search/jobs` |
| **Threat Intelligence** | Local `ThreatIOC` database + RFC1918 IP heuristics | Live **VirusTotal v3 API** IP/Domain reputation lookups (`VIRUSTOTAL_API_KEY`) |
| **Real-Time Alerts** | WebSocket updates on simulated scenarios | Live WebSocket alert & event broadcasts (`WS /api/ws/soc`) on every ingested event |

---

## 2. Important Architecture Note (Before Going Live)

WARDEN is a **SIEM & SOC Analytics Engine**, not a standalone kernel-level endpoint agent:
- It does **not** run a hidden Windows service inside FastAPI to automatically scrape `C:\Windows\System32\winevt\Logs` on your endpoints by itself.
- To monitor **real live Windows machines**, choose **one of two supported pipelines**:
  1. **Enterprise Pipeline (Splunk Universal Forwarder -> Splunk Cloud -> WARDEN):** Recommended for multi-endpoint SOC environments.
  2. **Direct Ingestion Pipeline (PowerShell / Python Host Script -> `POST /api/events`):** Ideal for testing WARDEN live directly from a Windows 11 PC or lab VM without Splunk Cloud.

---

## 3. Option A: Run WARDEN Live with Splunk Cloud

### Step 1: Forward Windows & Sysmon Logs to Splunk Cloud
1. Install **Microsoft Sysmon** on target Windows hosts (`Sysmon64.exe -accepteula -i sysmonconfig-export.xml`).
2. Install **Splunk Universal Forwarder**, apply your `splunkclouduf.spl` credentials, and deploy `splunk/inputs.conf` + `splunk/props.conf` from the WARDEN repository.
3. Verify events are arriving in Splunk Cloud under your target index (default: `windows_security`).

### Step 2: Configure `backend/.env`
Edit `backend/.env` (or pass environment variables in `docker-compose.yml`):

```env
# Required for Live Splunk REST API
SPLUNK_HOST=your-instance.splunkcloud.com
SPLUNK_PORT=8089
SPLUNK_TOKEN=your-splunk-bearer-token
# (Or use SPLUNK_USERNAME and SPLUNK_PASSWORD if not using a bearer token)
SPLUNK_INDEX=windows_security
SPLUNK_VERIFY_SSL=true

# Optional: Live Splunk HTTP Event Collector (HEC)
SPLUNK_HEC_URL=https://http-inputs-your-instance.splunkcloud.com:8088/services/collector/event
SPLUNK_HEC_TOKEN=your-hec-token

# Optional: Disable synthetic startup seeding on a fresh live database
SEED_DEMO_DATA=false
```

### Step 3: Restart & Verify Live Status
1. Restart the backend (`uvicorn app.main:app` or `docker compose up -d --build`).
2. Log in to the WARDEN UI and check **Settings** or query `GET /api/splunk/status`:
   - `mode` changes from `simulated_demo` to `splunk_live`.
   - `connected: true` confirms authentication to Splunk Cloud succeeded.
3. Click **Sync from Splunk** (calls `POST /api/splunk/sync`) whenever you want WARDEN to pull recent Windows Security/Sysmon events (`4624`, `4625`, `4672`, `4720`, `4732`, `4104`, Sysmon `1`, `10`), deduplicate via SHA-256 hash, run the detection engine, and broadcast alerts over WebSocket.
4. Use **Threat Hunting** (`POST /api/splunk/search`) to run live SPL searches directly against Splunk Cloud.

*(Note: `POST /api/splunk/sync` runs on-demand when triggered from the UI or via an external cron/Task Scheduler job calling the API.)*

---

## 4. Option B: Send Live Windows Logs Directly via `POST /api/events` (No Splunk Required)

You can stream real Windows Event Logs straight from any Windows 11 host into WARDEN's ingestion API (`POST /api/events`). Every event posted to this endpoint:
1. Is deduplicated using SHA-256 (`event_hash`) so duplicates return `409 Conflict` instead of inflating alerts.
2. Automatically updates the host's record in **Endpoint Assets**.
3. Immediately runs **`run_detection_engine()`** and fires **real-time WebSocket notifications** to open dashboards.

### Ready-to-Use PowerShell Live Forwarder Script (Windows 11)
Run PowerShell **as Administrator** (needed to read the Windows `Security` log) on a Windows host while WARDEN is running:

```powershell
# Configure target WARDEN API and analyst/admin credentials
$WardenUrl = "http://localhost:8000"   # Change to your WARDEN backend URL if remote
$Username  = "admin"
$Password  = "WardenAdmin#2026"        # Replace with your actual password

# 1. Authenticate to obtain JWT access token
$loginBody = @{ username = $Username; password = $Password } | ConvertTo-Json
$auth = Invoke-RestMethod -Uri "$WardenUrl/api/auth/login" -Method Post -ContentType "application/json" -Body $loginBody
$headers = @{ Authorization = "Bearer $($auth.access_token)" }

# 2. Read recent Windows Security events (4624=Logon, 4625=Failed Logon, 4672=Special Privs, 4720=Account Created)
$events = Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    ID        = 4624, 4625, 4672, 4720
    StartTime = (Get-Date).AddMinutes(-15)
} -ErrorAction SilentlyContinue | Select-Object -First 25

foreach ($ev in $events) {
    $eventId = [int]$ev.Id
    $status = if ($eventId -eq 4625) { "failure" } elseif ($eventId -eq 4624) { "success" } else { "info" }
    $severity = if ($eventId -in 4625, 4720) { "high" } elseif ($eventId -eq 4672) { "medium" } else { "low" }

    # Note: SecurityEventCreate validates data_source as "simulated" or "splunk_live"
    $payload = @{
        timestamp   = $ev.TimeCreated.ToUniversalTime().ToString("o")
        event_id    = $eventId
        source_type = "WindowsSecurity"
        channel     = "Security"
        hostname    = $ev.MachineName
        username    = if ($ev.Properties.Count -gt 5) { [string]$ev.Properties[5].Value } else { $env:USERNAME }
        status      = $status
        severity    = $severity
        description = ($ev.Message -split "`n")[0].Trim().Substring(0, [Math]::Min(300, ($ev.Message -split "`n")[0].Trim().Length))
        data_source = "splunk_live"
    } | ConvertTo-Json

    try {
        $res = Invoke-RestMethod -Uri "$WardenUrl/api/events" -Method Post -Headers $headers -ContentType "application/json" -Body $payload
        Write-Host "[SENT] EventID $eventId -> $($res.event_uid)"
    }
    catch {
        Write-Host "[SKIP/ERR] EventID $eventId : $($_.Exception.Message)"
    }
}
```

> **Tip:** Schedule this PowerShell script in **Windows Task Scheduler** every 1-5 minutes for continuous live endpoint monitoring into WARDEN.

---

## 5. Option C: Enable Live Threat Intelligence Lookups (VirusTotal v3)

Add your VirusTotal API key to `backend/.env`:
```env
VIRUSTOTAL_API_KEY=your_virustotal_v3_api_key
```
When configured:
- All IP and domain lookups in the **Threat Intelligence** page query VirusTotal v3 live from the backend (`X-Apikey` stays strictly server-side).
- Results enrich WARDEN's confidence scoring (`malicious` / `suspicious` / `clean`) alongside local IOC matches.

---

## 6. How to Tell Live vs. Simulated Data Apart in the UI

WARDEN never hides whether telemetry is real or synthetic:
- **Header & Splunk Status Badge:** Shows `DEMO / SIMULATED DATA` when Splunk is unconfigured and `SPLUNK CLOUD LIVE` when connected.
- **Event & Alert Badges:** Every event, alert, and endpoint record carries a `data_source` field (`simulated` vs `splunk_live`) displayed directly in tables so analysts always know the provenance of every alert.

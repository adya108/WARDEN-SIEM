# Testing & Validation Guide

## Automated Backend Verification (`pytest`)
Run the full automated backend test suite (covering Auth/RBAC, all 7 Detection Rules, Alert Escalation, Incident Lifecycle, Splunk Integration, Threat Intel, and CSV/PDF Reporting):

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pytest
```

## Frontend Production Build Check
```powershell
cd frontend
npm run build
```

## Scenario-by-Scenario Validation Matrix

| # | Test Scenario | Windows / Sysmon IDs | How to Trigger in UI / API | Expected Result |
|---|---------------|----------------------|----------------------------|-----------------|
| 1 | Brute-force login attempts | `4625` (>= 5 in 15m) | Security Events → **Simulate Attack Scenario** → `brute_force` | 6 events ingested; High alert `Brute-Force Login Attempts` generated |
| 2 | Multiple failed authentication attempts | `4625`, `4771`, `4776` | Simulate → `multiple_failed_auth` | 5 auth failure events; Medium alert generated |
| 3 | Suspicious PowerShell execution | `4104`, `4688`, Sysmon `1` | Simulate → `suspicious_powershell` or Dashboard quick button | Critical alert with Base64/IEX evidence |
| 4 | Privilege escalation indicators | `4672`, `4732`, Sysmon `10` | Simulate → `privilege_escalation` | Critical alert for Administrators group addition / LSASS access |
| 5 | Unauthorized account creation | `4720` | Simulate → `unauthorized_account` | High alert for unauthorized `svc_backdoor_*` account |
| 6 | Suspicious user login activity | `4624` (Type 10 / Threat IP) | Simulate → `suspicious_login` | High alert for external RDP logon |
| 7 | Auth failures followed by success | `4625` × 3+ → `4624` | Simulate → `fail_then_success` | Critical correlated compromise alert |
| 8 | Incident creation & resolution | — | Security Alerts → **Create Incident from Alert** → **Acknowledge** → Add Note → **Mark Resolved** | Incident status transitions cleanly, linked alerts/events shown, timeline & resolution notes saved |
| 9 | Reports & Splunk connectivity | — | Reports → **Export CSV / PDF**; Settings → **Sync Splunk Events / Test HEC** | Real MTTA/MTTR/FP metrics displayed; valid CSV/PDF downloads; Splunk status accurately reports Live vs Demo |
| 10 | MITRE ATT&CK & Threat Hunting | `4625`, `4104`, `10`, `4720` | MITRE ATT&CK page; Threat Hunting → **Run Threat Hunt** & **Save Query** | All 7 rules mapped to Enterprise techniques; hunting queries execute and log to history |
| 11 | Correlation & False-Positive Guards | `4672` (`SYSTEM`), `4688` (`Get-Date`), `4720` (`svc_iam_provisioner`) | Ingest benign events via `/api/events`; repeat exact payload | Duplicate events return `409 Conflict`; benign events create zero false alerts; related alerts share `correlation_group_id` |
| 12 | Endpoint Assets, Auth Rate Limit & Backups | — | Endpoint Assets page; 6 bad logins; Settings → **Create Backup Now** | Assets track health & live/simulated provenance; 6th failed login returns `429`; SQLite backup file created |

## Automated Test Files (`backend/tests/`)
- `test_auth_and_rbac.py`: JWT login, refresh token isolation, login rate limiting (429), RBAC 403 enforcement, audit logging.
- `test_detection_engine.py`: All 7 detection scenarios + configurable threshold updates.
- `test_correlation_and_quality.py`: Duplicate event suppression (409), false-positive resistance, alert correlation chains, confidence scoring.
- `test_mitre_and_hunting.py`: MITRE ATT&CK Enterprise mapping coverage, Threat Hunting execution, saved queries, execution history.
- `test_incidents_and_alerts.py`: Alert triage, escalation, incident acknowledgement, evidence retrieval, notes, timeline, resolution.
- `test_endpoints_and_analytics.py`: Endpoint asset CRUD, real DB MTTA/MTTR/FP analytics, integration health monitor, Admin DB backup.
- `test_splunk_integration.py`: Demo mode transparency, SPL query library, Splunk REST unreachable failure handling.
- `test_reports_and_intel.py`: Threat Intel IOC CRUD & lookup, CSV/PDF report exports.
- `test_detection_rule_lifecycle.py`: Custom rule creation, editing, version snapshots, modification history, toggle, viewer RBAC enforcement, reviewed false-positive feedback rates.
- `test_simulation_lab.py`: All 5 controlled attack simulation scenarios, `SIMULATED` labeling, 9-step workflow, history, cancellation.
- `test_playbooks.py`: All 7 built-in playbooks, step updates, evidence collection, and full end-to-end acceptance workflow (brute-force simulation → alert → MITRE → playbook → incident → resolution → analytics).
- `test_websocket.py`: WebSocket JWT authentication, refresh-token rejection, ping/pong heartbeat, RBAC payload redaction.
- `test_docker_configuration.py`: Non-root backend Dockerfile, Nginx SPA/WS proxy, external Splunk Cloud constraint, backup validation, and safe restore confirmation.

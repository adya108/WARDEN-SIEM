# Software Architecture — WARDEN SIEM

## 1. End-to-End Telemetry Pipeline

```text
+-------------------------------------------------------------------+
| Windows 11 / Windows Server Endpoint                              |
|  - Security Event Log (4624, 4625, 4672, 4688, 4720, 4732, 4771)  |
|  - Microsoft Sysmon/Operational (Event ID 1, 3, 10, 11, 22)       |
|  - PowerShell/Operational (Event ID 4104 ScriptBlock Logging)     |
+-------------------------------------------------------------------+
                                  │
                                  ▼
+-------------------------------------------------------------------+
| Splunk Universal Forwarder (splunk/inputs.conf & props.conf)      |
+-------------------------------------------------------------------+
                                  │ TLS 9997 / HEC
                                  ▼
+-------------------------------------------------------------------+
| Splunk Cloud SIEM                                                 |
|  - Primary SIEM Log Store (index=windows_security)                |
|  - SPL Correlation Queries (splunk/spl_queries.spl)               |
+-------------------------------------------------------------------+
                                  │ Splunk REST API (:8089) / HEC
                                  ▼
+-------------------------------------------------------------------+
| Python FastAPI Backend (backend/app/)                             |
|  - Auth & RBAC (JWT + Refresh + Rate Limiting + AuditLog)         |
|  - Detection & Correlation Engine (Confidence + FP Guards + Dedup)  |
|  - Rule Lifecycle (Versions, History, Reviewed Feedback, Testing)   |
|  - Attack Simulation Lab (5 Controlled Synthetic Scenarios)         |
|  - Investigation Playbooks (7 Analyst-Approved Checklists)          |
|  - Real-Time WebSocket Hub (WS /api/ws/soc + RBAC Sanitization)    |
|  - MITRE ATT&CK Mapping & Proactive Threat Hunting Engine           |
|  - Endpoint Asset Inventory & SOC Performance Analytics (MTTA/MTTR) |
|  - Threat Intelligence (Local IOC + optional VirusTotal v3)       |
|  - Report Engine (CSV & ReportLab PDF) + Backup/Restore & Health  |
|  - SQLAlchemy ORM + Alembic (SQLite dev / PostgreSQL prod)        |
+-------------------------------------------------------------------+
                                  │ HTTPS / WSS / JSON + Bearer JWT
                                  ▼
+-------------------------------------------------------------------+
| React.js + Tailwind + Recharts SOC Dashboard (WARDEN)             |
|  - 14 Modules: Dashboard, Events, Detection, Rule Lifecycle,      |
|    Attack Simulation, Playbooks, MITRE ATT&CK, Threat Hunting,    |
|    Alerts & Correlations, Incidents, Endpoints, Threat Intel,     |
|    Reports & Analytics, Settings & Backups                        |
+-------------------------------------------------------------------+
```

## 2. Database Schema (`backend/app/models.py`)

- `users`: SOC accounts (`admin`, `soc_analyst`, `viewer`), bcrypt hashes, activity timestamps.
- `security_events`: Normalized UTC Windows Security & Sysmon events with `event_hash` (SHA-256 duplicate prevention) and `data_source` (`simulated` vs `splunk_live`).
- `detection_rules`: 7 configurable correlation rules (`threshold`, `time_window_minutes`, `enabled`, `spl_query`, MITRE ATT&CK metadata).
- `alerts`: Generated alerts with `confidence_score` (0–100), `correlation_group_id`, `acknowledged_at`, `resolved_at`, `false_positive_reason`, evidence UIDs, recommended response steps, and `incident_id`.
- `incidents`, `incident_notes`, `incident_timeline`: Full SOC case-management lifecycle with `acknowledged_at` and `resolved_at`.
- `endpoint_assets`: Endpoint asset inventory (`hostname`, `ip_address`, `operating_system`, `monitoring_health`, `sysmon_status`, `forwarder_status`, `data_source`, `last_seen`).
- `saved_hunting_queries` & `query_execution_history`: Saved threat hunting queries/templates and persistent execution audit trail.
- `threat_iocs`: Watchlist indicators (`ip`, `domain`, `hash`) with confidence and hit counters.
- `audit_logs`: Immutable security trail of logins, rate-limit blocks, RBAC denials, rule modifications, escalations, backups, and report exports.
- `detection_rule_versions`, `detection_rule_history`, `detection_feedback`: Full rule lifecycle versioning, change audit log, and reviewed true-positive/false-positive feedback.
- `simulation_runs`, `simulation_events`: Controlled Attack Simulation Lab runs, 9-step workflow logs, and labeled `simulated` telemetry.
- `playbooks`, `playbook_executions`, `playbook_step_executions`: Analyst-approved SOC investigation templates, auto-collected evidence, and step completion tracking.
- `system_settings`: Operational configuration metadata.

## 3. PostgreSQL Readiness

`backend/app/database.py` inspects `DATABASE_URL`:
- When `sqlite:///...` is used, `check_same_thread=False` is applied.
- When `postgresql+psycopg2://...` is used, connection pooling (`pool_pre_ping=True`, `pool_size=10`, `max_overflow=20`) is enabled automatically with zero code changes.

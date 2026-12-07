# WARDEN SIEM — REST & WebSocket API Reference

Base URL: `/api` (Swagger UI available at `/docs`). All endpoints except `/api/health`, `/api/auth/login`, and `/api/auth/refresh` require `Authorization: Bearer <access_token>`.

## Authentication & RBAC
- `POST /api/auth/login` — Authenticate (`admin`, `soc_analyst`, `viewer`), returns `access_token` & `refresh_token` (rate-limited at 5 failed attempts / 60s → `429`).
- `POST /api/auth/refresh` — Exchange `refresh_token` for fresh tokens.
- `GET /api/auth/me` — Current analyst profile.
- `GET /api/auth/users`, `POST /api/auth/users` — List/provision SOC users (`admin`).

## Detection Rule Lifecycle (Module A)
- `GET /api/detection-rules` — List all rules with reviewed false-positive statistics.
- `GET /api/detection-rules/{id}` — Retrieve single rule details.
- `POST /api/detection-rules` — Create custom detection rule (`admin`, `soc_analyst`).
- `PUT /api/detection-rules/{id}` — Edit rule & create new version snapshot (`admin`, `soc_analyst`).
- `PATCH /api/detection-rules/{id}/toggle` — Enable/disable rule (`admin`, `soc_analyst`).
- `GET /api/detection-rules/{id}/history` — Rule modification audit timeline.
- `GET /api/detection-rules/{id}/versions` — Rule version snapshots.
- `POST /api/detection-rules/{id}/feedback` — Submit `true_positive` or `false_positive` feedback.
- `POST /api/detection-rules/{id}/test` — Dry-run rule against stored telemetry.

## Attack Simulation Lab (Module B)
- `GET /api/simulations/scenarios` — List the 5 controlled simulation scenarios.
- `POST /api/simulations/run` — Execute a synthetic simulation (`admin`, `soc_analyst`, rate-limited).
- `GET /api/simulations/history` — Recent simulation runs.
- `GET /api/simulations/{id}` — Detailed 9-step workflow & generated events.
- `POST /api/simulations/{id}/cancel` — Cancel a running simulation.

## SOC Investigation Playbooks (Module C)
- `GET /api/playbooks` — List all 7 built-in & custom playbooks.
- `GET /api/playbooks/{id}` — Get playbook template.
- `POST /api/playbooks` — Create custom playbook (`admin`, `soc_analyst`).
- `POST /api/playbooks/{id}/execute` — Start analyst-approved investigation & auto-collect evidence.
- `GET /api/playbooks/executions`, `GET /api/playbooks/executions/{id}` — List/inspect executions.
- `PATCH /api/playbooks/steps/{step_id}` — Update step completion & analyst notes.

## Real-Time WebSocket & Telemetry (Module D)
- `WS /api/ws/soc?token=<access_token>` — Authenticated real-time SOC event stream (`security_event.created`, `alert.created`, `alert.updated`, `incident.created`, `incident.updated`, `endpoint.status_changed`, `splunk.sync_completed`, `system.health_changed`).
- `GET /api/realtime/status` — Connected analysts count & last Splunk sync timestamp.

## Core SIEM, Hunting, MITRE, Endpoints, Incidents & Backups
- `GET /api/dashboard/summary` — KPIs, trends, severity distribution, endpoints.
- `GET /api/events`, `POST /api/events` — Paginated security event search & SHA-256 deduplicated ingest (`409` on duplicate).
- `GET /api/alerts`, `GET /api/alerts/correlations`, `PATCH /api/alerts/{id}/status`, `POST /api/alerts/{id}/escalate`
- `GET /api/incidents`, `POST /api/incidents`, `PATCH /api/incidents/{id}`, `POST /api/incidents/{id}/acknowledge`, `POST /api/incidents/{id}/notes`, `GET /api/incidents/{id}/evidence`
- `GET /api/mitre/matrix` — MITRE ATT&CK Enterprise coverage matrix.
- `GET /api/hunting/queries`, `POST /api/hunting/queries`, `POST /api/hunting/execute`, `GET /api/hunting/history`
- `GET /api/endpoints`, `POST /api/endpoints`, `PATCH /api/endpoints/{id}`, `GET /api/endpoints/{hostname}/details`
- `GET /api/analytics/performance` — Real DB-computed MTTA, MTTR, FP rate, confidence, rule effectiveness.
- `GET /api/reports/summary`, `GET /api/reports/export/csv`, `GET /api/reports/export/pdf`
- `GET /api/splunk/status`, `GET /api/splunk/queries`, `POST /api/splunk/search`, `POST /api/splunk/sync`, `POST /api/splunk/hec-test`
- `GET /api/settings`, `GET /api/settings/audit-logs`, `GET /api/settings/health-monitor`, `POST /api/settings/backup`, `GET /api/settings/backups`, `POST /api/settings/backups/{filename}/validate`, `POST /api/settings/restore`

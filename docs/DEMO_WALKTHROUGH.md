# Project Demonstration & Portfolio Walkthrough

## End-to-End WARDEN SOC Acceptance Walkthrough

1. **Authentication, RBAC & Real-Time WebSocket Status**:
   - Sign in as `analyst` (`WardenAnalyst#2026`) or `admin` (`WardenAdmin#2026`).
   - Highlight the header status strip: `WARDEN`, `WS: SIMULATED` (or `WS: LIVE` when Splunk Cloud is connected), and the `DEMO / SIMULATED DATA` badge.
2. **Attack Simulation Lab → Detection → Real-Time Notification**:
   - Open **Attack Simulation**, enter a lab hostname (`WIN-LAB-01`), and click **Run Simulation** on **Brute-Force Login Simulation**.
   - Walk through the 9-step workflow output (`4625` synthetic events generated → `brute_force_login` evaluated → alert created → MITRE `T1110.001` mapped) and show the live WebSocket notification badge updating in the header.
3. **Rule Lifecycle & MITRE ATT&CK Coverage**:
   - Open **Rule Lifecycle** to inspect rule versions (`v1`+), modification history, reviewed false-positive feedback rates, or create a custom rule.
   - Open **MITRE ATT&CK** to show Enterprise coverage across all 7 core rules and remediation guidance.
4. **Investigation Playbook Automation → Incident Resolution**:
   - Open **Playbooks**, select **Brute-force Login Investigation Playbook**, link the newly generated alert, and click **Execute Playbook**.
   - Review the auto-collected evidence, complete checklist steps with analyst notes, and escalate/resolve the linked **Incident** in **Incident Management**.
5. **SOC Analytics, Reports, Backups & Splunk Live Readiness**:
   - Open **Reports** to show live DB-computed MTTA, MTTR, False-Positive Rate, and export **CSV** / **PDF**.
   - Open **Settings** (as `admin`) to validate/create/restore database backups and review the immutable **Security Audit Log**.

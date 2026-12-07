"""Built-in Analyst-Approved SOC Investigation Playbook Templates (Module C)."""

from typing import Any, Dict, List


BUILTIN_PLAYBOOKS: List[Dict[str, Any]] = [
    {
        "playbook_key": "pb_brute_force_login",
        "name": "Brute-force Login Investigation Playbook",
        "description": "Structured SOC triage workflow for Event ID 4625 brute-force attempts. Analyst-approved steps only (no automated IP blocking).",
        "alert_type": "brute_force_login",
        "severity": "high",
        "mitre_technique": "T1110.001",
        "steps": [
            {"step_order": 1, "title": "Identify the source IP address", "description": "Extract offending IpAddress values from Event ID 4625 telemetry.", "guidance": "Confirm whether source IP is external or an internal misconfigured scanner."},
            {"step_order": 2, "title": "Analyse failed login frequency", "description": "Review failed logon burst cadence, sub-status codes (0xC000006A), and logon types.", "guidance": "Distinguish automated spray/brute-force from human mistypes."},
            {"step_order": 3, "title": "Identify the targeted username", "description": "Check TargetUserName fields to see if privileged or service accounts were targeted.", "guidance": "Prioritize Domain Admin, local admin, or VPN-enabled accounts."},
            {"step_order": 4, "title": "Check whether successful authentication followed repeated failures", "description": "Query Event ID 4624 for the targeted user/source IP within +/- 30 minutes.", "guidance": "If Event ID 4624 is present, escalate severity to CRITICAL immediately."},
            {"step_order": 5, "title": "Review associated endpoint events", "description": "Inspect process creation and Sysmon telemetry on the targeted host.", "guidance": "Look for lateral movement or post-logon reconnaissance."},
            {"step_order": 6, "title": "Check threat intelligence information", "description": "Run IP reputation lookup in Threat Intelligence module.", "guidance": "Record VirusTotal / local IOC confidence and category."},
            {"step_order": 7, "title": "Document investigation findings", "description": "Record concise technical evidence and timeline in analyst notes.", "guidance": "Include affected hosts, IPs, usernames, and Event UIDs."},
            {"step_order": 8, "title": "Assign incident severity and resolution status", "description": "Escalate to an Incident or mark alert status after containment approval.", "guidance": "Coordinate manual firewall block or password reset with IT Ops."},
        ],
        "recommended_next_steps": [
            "Request firewall team approval to block confirmed malicious external IPs.",
            "Reset passwords for any accounts showing 4625 -> 4624 compromise.",
        ],
    },
    {
        "playbook_key": "pb_suspicious_powershell",
        "name": "Suspicious PowerShell Execution Playbook",
        "description": "Analyst-guided investigation for obfuscated, encoded, or remote-download PowerShell executions (4104 / 4688 / Sysmon 1).",
        "alert_type": "suspicious_powershell",
        "severity": "critical",
        "mitre_technique": "T1059.001",
        "steps": [
            {"step_order": 1, "title": "Capture full CommandLine and ScriptBlockText", "description": "Retrieve Event ID 4104 and 4688/Sysmon 1 command payloads.", "guidance": "Preserve original raw JSON evidence."},
            {"step_order": 2, "title": "Decode Base64 or obfuscated payload", "description": "Safely decode -EncodedCommand UTF-16LE strings offline without executing.", "guidance": "Extract embedded URLs, IPs, or secondary stage filenames."},
            {"step_order": 3, "title": "Inspect parent process lineage", "description": "Verify Sysmon Event ID 1 ParentImage (e.g., WINWORD.EXE, wscript.exe, cmd.exe).", "guidance": "Office-spawned PowerShell indicates likely phishing macro or exploit."},
            {"step_order": 4, "title": "Check Threat Intelligence for extracted IOCs", "description": "Look up any domains or IPs referenced in DownloadString/Net.WebClient.", "guidance": "Add newly discovered C2 domains to Threat IOC watchlist."},
            {"step_order": 5, "title": "Review endpoint persistence & resolution", "description": "Document findings, link to Incident, and request host isolation if malicious.", "guidance": "Never auto-terminate host processes without responder sign-off."},
        ],
        "recommended_next_steps": [
            "Submit endpoint containment request to Tier-3 / IT Endpoint team.",
            "Scan host for scheduled tasks or registry Run key persistence.",
        ],
    },
    {
        "playbook_key": "pb_unauthorized_account_creation",
        "name": "Unauthorized Account Creation Playbook",
        "description": "Investigation checklist for Windows Event ID 4720 account creation outside approved provisioning.",
        "alert_type": "unauthorized_account_creation",
        "severity": "high",
        "mitre_technique": "T1136.001",
        "steps": [
            {"step_order": 1, "title": "Identify created account and creator", "description": "Extract TargetUserName and SubjectUserName from Event ID 4720.", "guidance": "Check against approved IAM service accounts."},
            {"step_order": 2, "title": "Verify IT change-management ticket", "description": "Confirm with Identity team if account provisioning was authorized.", "guidance": "Log ticket reference if legitimate."},
            {"step_order": 3, "title": "Check follow-on group privilege additions", "description": "Search Event IDs 4722 and 4732/4728 for the new account.", "guidance": "Addition to Administrators indicates active persistence."},
            {"step_order": 4, "title": "Document and escalate for remediation", "description": "Attach findings to Incident and request manual account disablement.", "guidance": "Audit creator session for prior compromise."},
        ],
        "recommended_next_steps": [
            "Obtain IAM approval to disable unauthorized account.",
            "Rotate credentials of the creating account.",
        ],
    },
    {
        "playbook_key": "pb_suspicious_remote_login",
        "name": "Suspicious Remote Login Playbook",
        "description": "Verification workflow for anomalous Event ID 4624 RDP / external network logons.",
        "alert_type": "suspicious_user_login",
        "severity": "high",
        "mitre_technique": "T1078",
        "steps": [
            {"step_order": 1, "title": "Inspect LogonType and source IP", "description": "Confirm LogonType (10 RDP / 3 Network) and source IP address.", "guidance": "Flag non-RFC1918 IPs on internal workstations."},
            {"step_order": 2, "title": "Check Threat Intelligence reputation", "description": "Evaluate source IP in Threat Intelligence module.", "guidance": "Check for VPN/Tor exit nodes or known scanners."},
            {"step_order": 3, "title": "Validate activity with account owner", "description": "Confirm out-of-band with user/manager whether remote access was expected.", "guidance": "Record confirmation timestamp in notes."},
            {"step_order": 4, "title": "Review post-login endpoint activity", "description": "Inspect events on the host occurring after the 4624 timestamp.", "guidance": "Update Incident status based on findings."},
        ],
        "recommended_next_steps": [
            "Revoke active sessions if user denies the logon.",
            "Restrict RDP exposure behind VPN + MFA.",
        ],
    },
    {
        "playbook_key": "pb_privilege_escalation",
        "name": "Privilege Escalation Indicators Playbook",
        "description": "Structured response for privileged group changes (4728/4732), SeDebugPrivilege abuse (4672), and Sysmon LSASS access (10).",
        "alert_type": "privilege_escalation",
        "severity": "critical",
        "mitre_technique": "T1068 / T1003.001",
        "steps": [
            {"step_order": 1, "title": "Validate privilege event context", "description": "Confirm whether event is routine SYSTEM/service behavior or an interactive user escalation.", "guidance": "Check Event ID 4732 group name and Sysmon Event ID 10 TargetImage."},
            {"step_order": 2, "title": "Inspect initiating process & binary path", "description": "Review ProcessName / SourceImage for credential dumping tools (e.g., procdump, mimikatz).", "guidance": "Collect SHA-256 hash if available."},
            {"step_order": 3, "title": "Audit privileged group membership", "description": "Verify current members of local Administrators / Domain Admins.", "guidance": "Identify any unauthorized additions."},
            {"step_order": 4, "title": "Escalate and coordinate containment", "description": "Create/update Incident and coordinate credential rotation with AD Admins.", "guidance": "Follow approved incident response sign-off."},
        ],
        "recommended_next_steps": [
            "Initiate host isolation via EDR/IT Ops approval.",
            "Rotate compromised account and KRBTGT secrets if LSASS was accessed.",
        ],
    },
    {
        "playbook_key": "pb_suspicious_ip",
        "name": "Suspicious IP Address Investigation Playbook",
        "description": "Triage workflow when telemetry matches a suspicious or malicious IP indicator.",
        "alert_type": "suspicious_ip",
        "severity": "high",
        "mitre_technique": "T1071",
        "steps": [
            {"step_order": 1, "title": "Correlate all events for the IP", "description": "Search Security Events and Threat Hunting across all endpoints for the IP.", "guidance": "Identify total host blast radius."},
            {"step_order": 2, "title": "Enrich via Threat Intelligence", "description": "Run reputation lookup and review IOC confidence/category.", "guidance": "Document ASN, country, and malicious engine hits."},
            {"step_order": 3, "title": "Assess successful connections or logons", "description": "Determine whether any Event ID 4624 or outbound network telemetry succeeded.", "guidance": "Escalate to Incident if interaction occurred."},
            {"step_order": 4, "title": "Recommend perimeter block", "description": "Submit analyst-approved block request to network security team.", "guidance": "Record ticket reference in incident timeline."},
        ],
        "recommended_next_steps": [
            "Update Threat IOC watchlist confidence and description.",
            "Monitor for recurring beacons from affected hosts.",
        ],
    },
    {
        "playbook_key": "pb_multiple_failed_auth",
        "name": "Multiple Failed Authentication Playbook",
        "description": "Investigation checklist for repeated Kerberos/NTLM/Windows authentication failures (4625/4771/4776).",
        "alert_type": "multiple_failed_auth",
        "severity": "medium",
        "mitre_technique": "T1110.003",
        "steps": [
            {"step_order": 1, "title": "Identify affected user and source IPs", "description": "Review Event IDs 4625, 4771, and 4776 for the targeted account.", "guidance": "Check if failures originate from multiple IPs (password spray)."},
            {"step_order": 2, "title": "Rule out cached credentials or expired service passwords", "description": "Verify whether a user recently changed their password and has stale mapped drives/tasks.", "guidance": "Mark false positive with reason if benign."},
            {"step_order": 3, "title": "Check for subsequent successful logon", "description": "Inspect Event ID 4624 for the account.", "guidance": "Escalate if external success occurred."},
            {"step_order": 4, "title": "Document investigation verdict", "description": "Record resolution notes or escalate to Incident.", "guidance": "Update alert status accordingly."},
        ],
        "recommended_next_steps": [
            "Notify user to update stale mobile/workstation credentials if benign.",
            "Reset password if external spraying is confirmed.",
        ],
    },
]

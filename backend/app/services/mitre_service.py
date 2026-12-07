"""MITRE ATT&CK Enterprise Mapping Service for WARDEN Detection Rules."""

from typing import Any, Dict, List
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models import Alert, DetectionRule


MITRE_ENTERPRISE_CATALOG: List[Dict[str, Any]] = [
    {
        "technique_id": "T1110.001",
        "technique_name": "Brute Force: Password Guessing",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "description": "Adversaries systematically guess passwords against exposed Windows authentication services (RDP, SMB, WinRM) to gain unauthorized account access.",
        "data_sources": ["Windows Security Event Log (4625)", "Splunk WinEventLog:Security"],
        "rule_keys": ["brute_force_login"],
        "investigation_recommendations": [
            "Identify offending source IPs via Event ID 4625 and block external scanners at the firewall/VPN.",
            "Correlate target accounts with Event ID 4624 to verify if any guessing attempt succeeded.",
            "Verify account lockout thresholds and enforce MFA on remote access gateways.",
        ],
    },
    {
        "technique_id": "T1110.003",
        "technique_name": "Brute Force: Password Spraying",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "description": "Adversaries test common passwords across one or multiple accounts using Kerberos pre-auth (4771), NTLM (4776), or standard logon failures (4625).",
        "data_sources": ["Windows Security Event Log (4625, 4771, 4776)"],
        "rule_keys": ["multiple_failed_auth"],
        "investigation_recommendations": [
            "Inspect Event IDs 4771 and 4776 across Domain Controllers for distributed source IPs.",
            "Check whether affected accounts are service accounts or privileged domain users.",
            "Force credential rotation and revoke active Kerberos TGTs if spray activity targets privileged users.",
        ],
    },
    {
        "technique_id": "T1059.001",
        "technique_name": "Command and Scripting Interpreter: PowerShell",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "description": "Adversaries abuse PowerShell with Base64 encoding (-EncodedCommand), hidden windows, AMSI bypasses, and download cradles (IEX/WebClient) to execute payloads in memory.",
        "data_sources": ["PowerShell ScriptBlock Logging (4104)", "Sysmon Process Create (1)", "Security Process Creation (4688)"],
        "rule_keys": ["suspicious_powershell"],
        "investigation_recommendations": [
            "Decode Base64 payloads captured in Event ID 4104 ScriptBlockText.",
            "Inspect Sysmon Event ID 1 parent-child process tree (e.g., WINWORD.EXE or cmd.exe spawning powershell.exe).",
            "Check Sysmon Event ID 3 network logs for outbound C2 callbacks following script execution.",
        ],
    },
    {
        "technique_id": "T1003.001",
        "technique_name": "OS Credential Dumping: LSASS Memory",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "description": "Adversaries access or dump the Local Security Authority Subsystem Service (lsass.exe) process memory to extract NTLM hashes, Kerberos tickets, or plaintext credentials.",
        "data_sources": ["Sysmon ProcessAccessed (10)", "Windows Security Special Privileges (4672)"],
        "rule_keys": ["privilege_escalation"],
        "investigation_recommendations": [
            "Inspect Sysmon Event ID 10 SourceImage and GrantedAccess mask targeting lsass.exe.",
            "Isolate the affected host immediately and treat all cached domain/local credentials as compromised.",
            "Confirm Credential Guard / LSA Protection (RunAsPPL) is enforced on the endpoint.",
        ],
    },
    {
        "technique_id": "T1068",
        "technique_name": "Exploitation for Privilege Escalation",
        "tactic_id": "TA0004",
        "tactic_name": "Privilege Escalation",
        "description": "Adversaries elevate privileges on Windows endpoints through local/domain Administrators group additions (4728/4732) or SeDebugPrivilege token abuse.",
        "data_sources": ["Windows Security Group Membership (4728, 4732)", "Special Privileges (4672)"],
        "rule_keys": ["privilege_escalation"],
        "investigation_recommendations": [
            "Validate group membership changes (4728/4732) against approved IT change tickets.",
            "Remove unauthorized members from Administrators / Domain Admins immediately.",
            "Audit parent process execution on the host prior to the privilege escalation event.",
        ],
    },
    {
        "technique_id": "T1136.001",
        "technique_name": "Create Account: Local Account",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "description": "Adversaries create unauthorized local or domain accounts (Event ID 4720) to maintain persistent access independent of compromised user passwords.",
        "data_sources": ["Windows Security Account Management (4720, 4722)"],
        "rule_keys": ["unauthorized_account_creation"],
        "investigation_recommendations": [
            "Verify whether the creator SubjectUserName is an authorized IAM provisioning workflow.",
            "Disable or delete the newly created account and inspect for follow-on Event ID 4732 group additions.",
            "Review logon session activity for the creating account across all domain hosts.",
        ],
    },
    {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "description": "Adversaries use stolen or valid credentials to log into Windows hosts via RDP (Logon Type 10) or network logons from threat-intel flagged external IPs.",
        "data_sources": ["Windows Security Logon (4624)"],
        "rule_keys": ["suspicious_user_login"],
        "investigation_recommendations": [
            "Check source IP reputation in Threat Intelligence and verify geographic/ASN ownership.",
            "Confirm directly with the account owner whether remote access was authorized.",
            "Monitor post-logon Sysmon process and lateral movement activity.",
        ],
    },
    {
        "technique_id": "T1110",
        "technique_name": "Brute Force (Failure-to-Success Compromise)",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "description": "Multi-event correlation identifying repeated failed logons (4625) immediately followed by a successful logon (4624), strongly indicating successful credential compromise.",
        "data_sources": ["Windows Security Logon (4625 + 4624)"],
        "rule_keys": ["fail_then_success"],
        "investigation_recommendations": [
            "Treat as confirmed or high-probability account compromise.",
            "Reset the user's password, revoke active sessions, and inspect host telemetry after the 4624 timestamp.",
            "Escalate immediately to a Tier-2 incident and block the originating IP.",
        ],
    },
]


def get_mitre_matrix_data(db: Session) -> Dict[str, Any]:
    """Return MITRE ATT&CK Enterprise mappings enriched with live rule coverage and alert counts."""
    rules_by_key = {r.rule_key: r for r in db.query(DetectionRule).all()}
    alert_counts_by_rule = dict(
        db.query(Alert.rule_key, func.count(Alert.id)).group_by(Alert.rule_key).all()
    )

    techniques_out = []
    tactic_summary: Dict[str, Dict[str, Any]] = {}

    for item in MITRE_ENTERPRISE_CATALOG:
        matched_rules = []
        total_alerts = 0
        any_enabled = False
        for rk in item["rule_keys"]:
            rule = rules_by_key.get(rk)
            if rule:
                cnt = alert_counts_by_rule.get(rk, 0)
                total_alerts += cnt
                if rule.enabled:
                    any_enabled = True
                matched_rules.append({
                    "rule_key": rule.rule_key,
                    "name": rule.name,
                    "severity": rule.severity,
                    "enabled": rule.enabled,
                    "threshold": rule.threshold,
                    "time_window_minutes": rule.time_window_minutes,
                    "alerts_triggered": cnt,
                })

        tech_entry = {
            **item,
            "covered": len(matched_rules) > 0 and any_enabled,
            "covering_rules": matched_rules,
            "alerts_triggered": total_alerts,
        }
        techniques_out.append(tech_entry)

        t_name = item["tactic_name"]
        if t_name not in tactic_summary:
            tactic_summary[t_name] = {
                "tactic_id": item["tactic_id"],
                "tactic_name": t_name,
                "techniques_count": 0,
                "covered_count": 0,
                "alerts_triggered": 0,
            }
        tactic_summary[t_name]["techniques_count"] += 1
        if tech_entry["covered"]:
            tactic_summary[t_name]["covered_count"] += 1
        tactic_summary[t_name]["alerts_triggered"] += total_alerts

    covered_total = sum(1 for t in techniques_out if t["covered"])
    return {
        "framework": "MITRE ATT&CK Enterprise",
        "total_techniques_mapped": len(techniques_out),
        "covered_techniques": covered_total,
        "coverage_percent": round((covered_total / len(techniques_out)) * 100, 1) if techniques_out else 0.0,
        "tactics": list(tactic_summary.values()),
        "techniques": techniques_out,
    }

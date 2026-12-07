"""Controlled Attack Simulation Scenario Definitions (Module B)."""

from typing import Any, Dict, List


SIMULATION_SCENARIOS: List[Dict[str, Any]] = [
    {
        "scenario_key": "brute_force_login",
        "name": "Brute-Force Login Simulation",
        "description": (
            "Generates synthetic Windows Event ID 4625 failed logon bursts against a lab endpoint "
            "to validate threshold-based brute-force detection."
        ),
        "severity": "high",
        "event_ids": [4625],
        "expected_rule_key": "brute_force_login",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.001 - Brute Force: Password Guessing",
        "safety_notice": "SIMULATED TELEMETRY ONLY: Generates synthetic database events; no real authentication attempts are sent.",
        "recommendations": [
            "Identify offending source IP in Event ID 4625 and block at perimeter firewall/VPN.",
            "Verify whether any Event ID 4624 logon succeeded for the targeted username.",
            "Enforce account lockout thresholds and MFA on exposed remote services.",
        ],
    },
    {
        "scenario_key": "suspicious_powershell",
        "name": "Suspicious PowerShell Simulation",
        "description": (
            "Generates synthetic PowerShell ScriptBlock (Event ID 4104) and Process Creation (Event ID 4688) "
            "events containing Base64-encoded download cradle patterns."
        ),
        "severity": "critical",
        "event_ids": [4104, 4688],
        "expected_rule_key": "suspicious_powershell",
        "mitre_tactic": "Execution",
        "mitre_technique": "T1059.001 - Command and Scripting Interpreter: PowerShell",
        "safety_notice": "SIMULATED TELEMETRY ONLY: No scripts or commands are executed on any operating system.",
        "recommendations": [
            "Decode Base64/obfuscated ScriptBlockText captured in Event ID 4104.",
            "Inspect parent process lineage (e.g., Office/cmd spawning powershell.exe).",
            "Verify AMSI and Constrained Language Mode enforcement on the host.",
        ],
    },
    {
        "scenario_key": "unauthorized_account_creation",
        "name": "Unauthorized Account Creation Simulation",
        "description": (
            "Generates a synthetic Windows Event ID 4720 user account creation event outside approved IAM provisioning."
        ),
        "severity": "high",
        "event_ids": [4720],
        "expected_rule_key": "unauthorized_account_creation",
        "mitre_tactic": "Persistence",
        "mitre_technique": "T1136.001 - Create Account: Local Account",
        "safety_notice": "SIMULATED TELEMETRY ONLY: No local or domain user accounts are created on Windows.",
        "recommendations": [
            "Verify whether an approved IAM change ticket exists for the newly created account.",
            "Check for follow-on Event ID 4722 (enable) and 4732 (Administrators group addition).",
            "Disable unauthorized persistence accounts after analyst confirmation.",
        ],
    },
    {
        "scenario_key": "suspicious_remote_login",
        "name": "Suspicious Remote Login Simulation",
        "description": (
            "Generates a synthetic Windows Event ID 4624 LogonType 10 (RDP) event from a threat-intel flagged external IP."
        ),
        "severity": "high",
        "event_ids": [4624],
        "expected_rule_key": "suspicious_user_login",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1078 - Valid Accounts",
        "safety_notice": "SIMULATED TELEMETRY ONLY: Synthetic logon telemetry only; no remote sessions are initiated.",
        "recommendations": [
            "Validate external source IP reputation in Threat Intelligence.",
            "Confirm remote RDP logon authorization with the account owner.",
            "Review post-login process execution for lateral movement indicators.",
        ],
    },
    {
        "scenario_key": "privilege_activity",
        "name": "Privilege-Related Activity Simulation",
        "description": (
            "Generates both a benign routine SYSTEM Event ID 4672 (demonstrating false-positive suppression) "
            "and a contextual local Administrators group addition (Event ID 4732) to showcase contextual detection."
        ),
        "severity": "critical",
        "event_ids": [4672, 4732],
        "expected_rule_key": "privilege_escalation",
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique": "T1068 - Exploitation for Privilege Escalation",
        "safety_notice": "SIMULATED TELEMETRY ONLY: Demonstrates contextual privilege logic without modifying host privileges.",
        "recommendations": [
            "Distinguish routine SYSTEM 4672 token assignments from unauthorized group modifications (4728/4732).",
            "Audit Administrators membership and verify change-management authorization.",
            "Inspect parent process execution on the endpoint.",
        ],
    },
]

SCENARIOS_BY_KEY: Dict[str, Dict[str, Any]] = {s["scenario_key"]: s for s in SIMULATION_SCENARIOS}

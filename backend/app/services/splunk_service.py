"""Splunk Cloud REST API & HEC Integration Service + SPL Query Library."""

from datetime import datetime, timezone
import json
import uuid
from typing import Any, Dict, List
import httpx
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import SecurityEvent
from app.services.detection_engine import compute_event_hash, normalize_timestamp_utc, sync_endpoint_from_event

SPL_QUERY_LIBRARY: Dict[str, Dict[str, str]] = {
    "brute_force_login": {
        "name": "Brute-Force Login Attempts (Event ID 4625)",
        "spl": (
            'index=windows_security sourcetype="WinEventLog:Security" EventCode=4625 '
            '| stats count min(_time) as first_seen max(_time) as last_seen values(TargetUserName) as users by IpAddress, host '
            '| where count >= 5 | sort -count'
        ),
    },
    "multiple_failed_auth": {
        "name": "Multiple Failed Authentication Attempts (4625 / 4771 / 4776)",
        "spl": (
            'index=windows_security sourcetype="WinEventLog:Security" (EventCode=4625 OR EventCode=4771 OR EventCode=4776) '
            '| bucket _time span=10m | stats count values(IpAddress) as src_ips values(EventCode) as event_ids by _time, TargetUserName, host '
            '| where count >= 4'
        ),
    },
    "suspicious_powershell": {
        "name": "Suspicious PowerShell Execution (4104 / 4688 / Sysmon 1)",
        "spl": (
            'index=windows_security (EventCode=4104 OR EventCode=4688 OR (sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1)) '
            '| search (powershell OR pwsh) AND ("-enc" OR "-EncodedCommand" OR "IEX" OR "Invoke-Expression" OR "DownloadString" OR "FromBase64String" OR "-w hidden") '
            '| table _time host User Image ParentImage CommandLine ScriptBlockText'
        ),
    },
    "privilege_escalation": {
        "name": "Privilege Escalation Indicators (4672 / 4728 / 4732 / Sysmon 10)",
        "spl": (
            'index=windows_security (EventCode=4728 OR EventCode=4732 OR (EventCode=4672 NOT TargetUserName IN ("SYSTEM","LOCAL SERVICE","NETWORK SERVICE")) '
            'OR (sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10 TargetImage="*lsass.exe")) '
            '| table _time host EventCode TargetUserName SubjectUserName GroupName SourceImage TargetImage'
        ),
    },
    "unauthorized_account_creation": {
        "name": "Unauthorized Account Creation (Event ID 4720)",
        "spl": (
            'index=windows_security sourcetype="WinEventLog:Security" EventCode=4720 '
            '| table _time host SubjectUserName TargetUserName EventCode '
            '| sort -_time'
        ),
    },
    "suspicious_user_login": {
        "name": "Suspicious User Login Activity (Event ID 4624)",
        "spl": (
            'index=windows_security sourcetype="WinEventLog:Security" EventCode=4624 LogonType IN (3, 10) '
            '| where NOT cidrmatch("10.0.0.0/8", IpAddress) AND NOT cidrmatch("192.168.0.0/16", IpAddress) '
            '| table _time host TargetUserName IpAddress LogonType'
        ),
    },
    "fail_then_success": {
        "name": "Repeated Auth Failures Followed by Success (4625 -> 4624)",
        "spl": (
            'index=windows_security sourcetype="WinEventLog:Security" (EventCode=4625 OR EventCode=4624) '
            '| transaction TargetUserName IpAddress maxspan=15m startswith=(EventCode=4625) endswith=(EventCode=4624) '
            '| eval fail_count=mvcount(mvfilter(match(EventCode,"4625"))) '
            '| where fail_count >= 3 | table _time host TargetUserName IpAddress fail_count duration'
        ),
    },
}


class SplunkService:
    """Handles Splunk Cloud REST API searches, HEC ingestion, and transparent fallback status."""

    def __init__(self) -> None:
        self.settings = get_settings()

    def _auth_headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.settings.SPLUNK_TOKEN:
            headers["Authorization"] = f"Bearer {self.settings.SPLUNK_TOKEN}"
        return headers

    def _basic_auth(self):
        if not self.settings.SPLUNK_TOKEN and self.settings.SPLUNK_USERNAME:
            return (self.settings.SPLUNK_USERNAME, self.settings.SPLUNK_PASSWORD)
        return None

    def get_status(self) -> Dict[str, Any]:
        configured = self.settings.splunk_configured
        hec_configured = self.settings.splunk_hec_configured
        status_info: Dict[str, Any] = {
            "configured": configured,
            "hec_configured": hec_configured,
            "connected": False,
            "mode": "splunk_live" if configured else "simulated_demo",
            "splunk_host": self.settings.SPLUNK_HOST or "Not Configured",
            "splunk_index": self.settings.SPLUNK_INDEX,
            "server_version": None,
            "message": (
                "Splunk Cloud credentials configured. Ready for live REST API & SPL queries."
                if configured
                else "Running in Demo Mode with synthetic Windows/Sysmon telemetry. Configure SPLUNK_HOST and credentials in backend/.env for live SIEM ingestion."
            ),
        }
        if not configured:
            return status_info

        url = f"https://{self.settings.SPLUNK_HOST}:{self.settings.SPLUNK_PORT}/services/server/info?output_mode=json"
        try:
            with httpx.Client(verify=self.settings.SPLUNK_VERIFY_SSL, timeout=6.0) as client:
                resp = client.get(url, headers=self._auth_headers(), auth=self._basic_auth())
                if resp.status_code == 200:
                    payload = resp.json()
                    entry = (payload.get("entry") or [{}])[0]
                    content = entry.get("content") or {}
                    status_info["connected"] = True
                    status_info["server_version"] = content.get("version")
                    status_info["message"] = f"Connected to Splunk Cloud ({content.get('serverName', self.settings.SPLUNK_HOST)})"
                else:
                    status_info["message"] = f"Splunk API responded with HTTP {resp.status_code}"
        except Exception as exc:
            status_info["message"] = f"Splunk connection unreachable: {exc.__class__.__name__}"

        return status_info

    def execute_spl_search(
        self,
        db: Session,
        spl_query: str,
        earliest_time: str = "-24h",
        latest_time: str = "now",
        max_results: int = 50,
    ) -> Dict[str, Any]:
        """Execute SPL against Splunk Cloud oneshot endpoint, or return clearly labeled simulated preview."""
        if not self.settings.splunk_configured:
            # Never pretend simulated results came from Splunk Cloud
            events = (
                db.query(SecurityEvent)
                .order_by(SecurityEvent.timestamp.desc())
                .limit(max_results)
                .all()
            )
            q_low = spl_query.lower()
            filtered = []
            for ev in events:
                blob = f"{ev.event_id} {ev.hostname} {ev.username} {ev.source_ip or ''} {ev.description} {ev.command_line or ''}".lower()
                if "4625" in q_low and ev.event_id != 4625 and "4624" not in q_low:
                    continue
                if "4720" in q_low and ev.event_id != 4720:
                    continue
                if "4104" in q_low and ev.event_id not in (4104, 4688, 1):
                    continue
                if "powershell" in q_low and "powershell" not in blob:
                    continue
                filtered.append(
                    {
                        "_time": ev.timestamp.isoformat(),
                        "event_uid": ev.event_uid,
                        "EventCode": ev.event_id,
                        "host": ev.hostname,
                        "TargetUserName": ev.username,
                        "IpAddress": ev.source_ip,
                        "CommandLine": ev.command_line,
                        "severity": ev.severity,
                        "description": ev.description,
                        "data_source": "simulated",
                    }
                )
            return {
                "mode": "simulated_preview",
                "splunk_connected": False,
                "notice": "Splunk Cloud is not configured. Displaying clearly labeled SIMULATED local telemetry preview matching the SPL filter.",
                "query": spl_query,
                "count": len(filtered),
                "results": filtered,
            }

        url = f"https://{self.settings.SPLUNK_HOST}:{self.settings.SPLUNK_PORT}/services/search/jobs"
        form_data = {
            "search": spl_query if spl_query.strip().startswith("|") else f"search {spl_query}",
            "exec_mode": "oneshot",
            "earliest_time": earliest_time,
            "latest_time": latest_time,
            "count": str(max_results),
            "output_mode": "json",
        }
        try:
            with httpx.Client(verify=self.settings.SPLUNK_VERIFY_SSL, timeout=20.0) as client:
                resp = client.post(url, data=form_data, headers=self._auth_headers(), auth=self._basic_auth())
                resp.raise_for_status()
                data = resp.json()
                results = data.get("results", [])
                return {
                    "mode": "splunk_live",
                    "splunk_connected": True,
                    "notice": "Live results retrieved from Splunk Cloud REST API.",
                    "query": spl_query,
                    "count": len(results),
                    "results": results,
                }
        except Exception as exc:
            return {
                "mode": "splunk_error",
                "splunk_connected": False,
                "notice": f"Splunk REST query failed: {exc}",
                "query": spl_query,
                "count": 0,
                "results": [],
            }

    def sync_live_events(self, db: Session, max_results: int = 50) -> Dict[str, Any]:
        """Pull recent Windows Security & Sysmon events from Splunk Cloud into local DB."""
        if not self.settings.splunk_configured:
            return {
                "synced": 0,
                "mode": "simulated_demo",
                "message": "Splunk Cloud credentials not configured; skipped live sync.",
            }

        spl = f'index={self.settings.SPLUNK_INDEX} (EventCode=4624 OR EventCode=4625 OR EventCode=4672 OR EventCode=4720 OR EventCode=4732 OR EventCode=4104 OR EventCode=1 OR EventCode=10) | head {max_results}'
        search_out = self.execute_spl_search(db, spl, earliest_time="-24h", max_results=max_results)
        if search_out["mode"] != "splunk_live":
            return {"synced": 0, "mode": search_out["mode"], "message": search_out["notice"]}

        imported = 0
        for row in search_out["results"]:
            raw_id = row.get("_cd") or row.get("event_uid") or uuid.uuid4().hex[:10]
            uid = f"SPL-{raw_id}"
            if db.query(SecurityEvent).filter(SecurityEvent.event_uid == uid).first():
                continue
            eid = int(row.get("EventCode") or row.get("EventID") or 4624)
            ts_str = row.get("_time")
            try:
                ts = normalize_timestamp_utc(datetime.fromisoformat(ts_str.replace("Z", "+00:00"))) if ts_str else datetime.now(timezone.utc)
            except Exception:
                ts = datetime.now(timezone.utc)
            host = row.get("host", "SPLUNK-HOST")
            user = row.get("TargetUserName") or row.get("User") or "unknown"
            src_ip = row.get("IpAddress") or row.get("SourceIp")
            cmd = row.get("CommandLine") or row.get("ScriptBlockText")
            desc = row.get("Message", f"Splunk Cloud EventCode {eid}")
            ev_hash = compute_event_hash(ts, eid, host, user, src_ip, cmd, desc)
            if db.query(SecurityEvent).filter(SecurityEvent.event_hash == ev_hash).first():
                continue
            ev = SecurityEvent(
                event_uid=uid,
                timestamp=ts,
                event_id=eid,
                source_type="Sysmon" if eid in (1, 3, 10) else "WindowsSecurity",
                channel=row.get("Channel", "Security"),
                hostname=host,
                username=user,
                source_ip=src_ip,
                process_name=row.get("Image") or row.get("ProcessName"),
                command_line=cmd,
                status="failure" if eid in (4625, 4771, 4776) else "info",
                severity="high" if eid in (4625, 4720, 4732, 4104) else "low",
                description=desc,
                raw_log=json.dumps(row),
                data_source="splunk_live",
                event_hash=ev_hash,
            )
            db.add(ev)
            sync_endpoint_from_event(db, ev)
            imported += 1

        db.commit()
        return {"synced": imported, "mode": "splunk_live", "message": f"Synced {imported} live events from Splunk Cloud."}

    def send_hec_event(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Send an alert or audit event to Splunk HTTP Event Collector (HEC)."""
        if not self.settings.splunk_hec_configured:
            return {
                "sent": False,
                "mode": "simulated_demo",
                "message": "Splunk HEC URL/token not configured in environment.",
            }
        headers = {
            "Authorization": f"Splunk {self.settings.SPLUNK_HEC_TOKEN}",
            "Content-Type": "application/json",
        }
        body = {
            "sourcetype": "warden:siem:alert",
            "index": self.settings.SPLUNK_INDEX,
            "event": payload,
        }
        try:
            with httpx.Client(verify=self.settings.SPLUNK_VERIFY_SSL, timeout=8.0) as client:
                resp = client.post(self.settings.SPLUNK_HEC_URL, headers=headers, json=body)
                resp.raise_for_status()
                return {"sent": True, "mode": "splunk_live", "message": "Event delivered to Splunk HEC."}
        except Exception as exc:
            return {"sent": False, "mode": "splunk_error", "message": f"HEC delivery failed: {exc}"}

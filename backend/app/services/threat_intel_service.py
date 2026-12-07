"""Threat Intelligence Service: VirusTotal v3 lookup (server-side env key) + local IOC reputation store."""

from datetime import datetime, timezone
from typing import Any, Dict
import httpx
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import SecurityEvent, ThreatIOC


class ThreatIntelService:
    """Provides IP & domain reputation lookups without exposing API keys to the client."""

    def __init__(self) -> None:
        self.settings = get_settings()

    def lookup_reputation(self, db: Session, indicator: str, ioc_type: str) -> Dict[str, Any]:
        cleaned = indicator.strip().lower()
        local_ioc = db.query(ThreatIOC).filter(ThreatIOC.indicator == cleaned).first()
        related_events = (
            db.query(SecurityEvent)
            .filter((SecurityEvent.source_ip == cleaned) | (SecurityEvent.destination_ip == cleaned))
            .count()
        )

        result: Dict[str, Any] = {
            "indicator": cleaned,
            "ioc_type": ioc_type,
            "threat_level": local_ioc.threat_level if local_ioc else "unknown",
            "confidence": local_ioc.confidence if local_ioc else 0,
            "category": local_ioc.category if local_ioc else "Unclassified",
            "local_ioc_match": bool(local_ioc),
            "local_description": local_ioc.description if local_ioc else None,
            "observed_in_events": related_events,
            "virustotal_enabled": bool(self.settings.VIRUSTOTAL_API_KEY),
            "virustotal": None,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

        if self.settings.VIRUSTOTAL_API_KEY:
            vt_endpoint = (
                f"https://www.virustotal.com/api/v3/ip_addresses/{cleaned}"
                if ioc_type == "ip"
                else f"https://www.virustotal.com/api/v3/domains/{cleaned}"
            )
            try:
                with httpx.Client(timeout=8.0) as client:
                    resp = client.get(
                        vt_endpoint,
                        headers={"x-apikey": self.settings.VIRUSTOTAL_API_KEY},
                    )
                    if resp.status_code == 200:
                        attrs = resp.json().get("data", {}).get("attributes", {})
                        stats = attrs.get("last_analysis_stats", {})
                        mal = int(stats.get("malicious", 0))
                        susp = int(stats.get("suspicious", 0))
                        result["virustotal"] = {
                            "malicious": mal,
                            "suspicious": susp,
                            "harmless": int(stats.get("harmless", 0)),
                            "undetected": int(stats.get("undetected", 0)),
                            "reputation": attrs.get("reputation", 0),
                            "country": attrs.get("country"),
                            "as_owner": attrs.get("as_owner"),
                        }
                        if mal >= 3:
                            result["threat_level"] = "malicious"
                            result["confidence"] = min(99, 65 + mal * 4)
                        elif mal > 0 or susp > 0:
                            result["threat_level"] = "suspicious"
                            result["confidence"] = max(result["confidence"], 60)
                        elif not local_ioc:
                            result["threat_level"] = "clean"
                            result["confidence"] = 85
                    else:
                        result["virustotal"] = {"error": f"VirusTotal HTTP {resp.status_code}"}
            except Exception as exc:
                result["virustotal"] = {"error": f"VirusTotal lookup failed: {exc.__class__.__name__}"}
        else:
            # Local heuristic fallback when VT API key is not configured
            if not local_ioc:
                if any(cleaned.startswith(p) for p in ("10.", "192.168.", "127.")):
                    result["threat_level"] = "clean"
                    result["category"] = "Internal RFC1918 Address"
                    result["confidence"] = 90
                elif related_events > 0:
                    result["threat_level"] = "suspicious"
                    result["category"] = "Observed in Local Security Alerts"
                    result["confidence"] = 65

        return result

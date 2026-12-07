"""Pydantic v2 validation schemas for all API endpoints."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator
import re


SeverityType = Literal["critical", "high", "medium", "low"]
RoleType = Literal["admin", "soc_analyst", "viewer"]
AlertStatusType = Literal["new", "acknowledged", "investigating", "resolved", "false_positive"]
IncidentStatusType = Literal["open", "investigating", "contained", "resolved", "closed"]
IOCType = Literal["ip", "domain", "hash"]
ThreatLevelType = Literal["malicious", "suspicious", "clean", "unknown"]


# --- Auth & User Schemas ---
class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)


class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(..., min_length=5, max_length=128)
    full_name: str = Field(..., min_length=2, max_length=128)
    password: str = Field(..., min_length=8, max_length=128)
    role: RoleType = "soc_analyst"

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v):
            raise ValueError("Invalid email address format")
        return v.lower()


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime
    last_login: Optional[datetime] = None

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: Optional[str] = None
    token_type: str = "bearer"
    expires_in: int = 3600
    user: UserOut


class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(..., min_length=20)


# --- Security Events ---
class SecurityEventCreate(BaseModel):
    timestamp: Optional[datetime] = None
    event_id: int = Field(..., ge=1, le=65535)
    source_type: Literal["WindowsSecurity", "Sysmon", "PowerShell"] = "WindowsSecurity"
    channel: str = Field(default="Security", max_length=128)
    hostname: str = Field(..., min_length=1, max_length=128)
    username: str = Field(..., min_length=1, max_length=128)
    source_ip: Optional[str] = Field(default=None, max_length=64)
    destination_ip: Optional[str] = Field(default=None, max_length=64)
    process_name: Optional[str] = Field(default=None, max_length=255)
    command_line: Optional[str] = None
    parent_process: Optional[str] = Field(default=None, max_length=255)
    logon_type: Optional[int] = Field(default=None, ge=0, le=20)
    status: Literal["success", "failure", "info", "warning"] = "info"
    severity: SeverityType = "low"
    description: str = Field(..., min_length=3, max_length=2000)
    raw_log: Optional[Dict[str, Any]] = None
    data_source: Literal["simulated", "splunk_live"] = "simulated"


class SecurityEventOut(BaseModel):
    id: int
    event_uid: str
    timestamp: datetime
    event_id: int
    source_type: str
    channel: str
    hostname: str
    username: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    process_name: Optional[str] = None
    command_line: Optional[str] = None
    parent_process: Optional[str] = None
    logon_type: Optional[int] = None
    status: str
    severity: str
    description: str
    raw_log: str
    data_source: str
    ingested_at: datetime

    model_config = {"from_attributes": True}


class SimulationScenarioRequest(BaseModel):
    scenario: Literal[
        "brute_force",
        "multiple_failed_auth",
        "suspicious_powershell",
        "privilege_escalation",
        "unauthorized_account",
        "suspicious_login",
        "fail_then_success",
    ]
    hostname: str = Field(default="WIN-WKSTN-04", min_length=2, max_length=64)
    username: str = Field(default="j.miller", min_length=2, max_length=64)
    source_ip: str = Field(default="185.220.101.47", min_length=7, max_length=64)


# --- Detection Rules ---
class DetectionRuleCreate(BaseModel):
    rule_key: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-z0-9_]+$")
    name: str = Field(..., min_length=3, max_length=128)
    description: str = Field(..., min_length=5, max_length=2000)
    severity: SeverityType = "high"
    event_ids: str = Field(..., min_length=1, max_length=128)
    threshold: int = Field(default=1, ge=1, le=500)
    time_window_minutes: int = Field(default=15, ge=1, le=1440)
    enabled: bool = True
    mitre_tactic: str = Field(default="Execution", max_length=128)
    mitre_technique: str = Field(default="T1059", max_length=64)
    spl_query: str = Field(..., min_length=3, max_length=4000)
    condition_keyword: Optional[str] = Field(default=None, max_length=255)
    change_reason: Optional[str] = Field(default="Initial rule creation", max_length=500)


class DetectionRuleUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=3, max_length=128)
    description: Optional[str] = Field(default=None, min_length=5, max_length=2000)
    event_ids: Optional[str] = Field(default=None, min_length=1, max_length=128)
    threshold: Optional[int] = Field(default=None, ge=1, le=500)
    time_window_minutes: Optional[int] = Field(default=None, ge=1, le=1440)
    enabled: Optional[bool] = None
    severity: Optional[SeverityType] = None
    mitre_tactic: Optional[str] = Field(default=None, max_length=128)
    mitre_technique: Optional[str] = Field(default=None, max_length=64)
    spl_query: Optional[str] = Field(default=None, min_length=3, max_length=4000)
    condition_keyword: Optional[str] = Field(default=None, max_length=255)
    change_reason: Optional[str] = Field(default=None, max_length=500)


class DetectionRuleFeedbackCreate(BaseModel):
    verdict: Literal["true_positive", "false_positive"]
    alert_id: Optional[int] = None
    notes: Optional[str] = Field(default=None, max_length=1000)


class DetectionRuleOut(BaseModel):
    id: int
    rule_key: str
    name: str
    description: str
    severity: str
    event_ids: str
    threshold: int
    time_window_minutes: int
    enabled: bool
    mitre_tactic: str
    mitre_technique: str
    spl_query: str
    condition_keyword: Optional[str] = None
    is_custom: bool = False
    version: int = 1
    created_by: str = "system"
    updated_by: str = "system"
    created_at: Optional[datetime] = None
    updated_at: datetime

    model_config = {"from_attributes": True}


# --- Alerts ---
class AlertStatusUpdate(BaseModel):
    status: AlertStatusType
    false_positive_reason: Optional[str] = Field(default=None, max_length=1000)


class AlertOut(BaseModel):
    id: int
    alert_uid: str
    title: str
    rule_key: str
    severity: str
    status: str
    source_ip: Optional[str] = None
    username: Optional[str] = None
    hostname: Optional[str] = None
    description: str
    recommended_steps: List[str]
    evidence_event_ids: List[str]
    data_source: str
    confidence_score: int = 75
    correlation_group_id: Optional[str] = None
    detected_at: datetime
    acknowledged_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None
    false_positive_reason: Optional[str] = None
    updated_at: datetime
    incident_id: Optional[int] = None


# --- Incidents ---
class IncidentCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    severity: SeverityType = "high"
    assigned_to: Optional[str] = Field(default=None, max_length=64)
    summary: str = Field(..., min_length=5, max_length=4000)
    alert_ids: List[int] = Field(default_factory=list)


class IncidentUpdate(BaseModel):
    severity: Optional[SeverityType] = None
    status: Optional[IncidentStatusType] = None
    assigned_to: Optional[str] = Field(default=None, max_length=64)
    resolution_notes: Optional[str] = Field(default=None, max_length=4000)


class IncidentNoteCreate(BaseModel):
    content: str = Field(..., min_length=2, max_length=4000)


class IncidentNoteOut(BaseModel):
    id: int
    incident_id: int
    author: str
    content: str
    created_at: datetime

    model_config = {"from_attributes": True}


class IncidentTimelineOut(BaseModel):
    id: int
    incident_id: int
    actor: str
    action: str
    details: str
    timestamp: datetime

    model_config = {"from_attributes": True}


class IncidentOut(BaseModel):
    id: int
    incident_uid: str
    title: str
    severity: str
    status: str
    assigned_to: Optional[str] = None
    created_by: str
    summary: str
    resolution_notes: Optional[str] = None
    created_at: datetime
    acknowledged_at: Optional[datetime] = None
    updated_at: datetime
    resolved_at: Optional[datetime] = None
    linked_alerts_count: int = 0
    notes: List[IncidentNoteOut] = Field(default_factory=list)
    timeline: List[IncidentTimelineOut] = Field(default_factory=list)


# --- Threat Intelligence ---
class ThreatIOCCreate(BaseModel):
    indicator: str = Field(..., min_length=3, max_length=255)
    ioc_type: IOCType
    threat_level: ThreatLevelType = "suspicious"
    category: str = Field(default="Command & Control", max_length=128)
    confidence: int = Field(default=80, ge=0, le=100)
    description: str = Field(..., min_length=3, max_length=2000)


class ThreatIOCOut(BaseModel):
    id: int
    indicator: str
    ioc_type: str
    threat_level: str
    category: str
    source: str
    confidence: int
    description: str
    hit_count: int
    first_seen: datetime
    last_seen: datetime

    model_config = {"from_attributes": True}


class ReputationLookupRequest(BaseModel):
    indicator: str = Field(..., min_length=3, max_length=255)
    ioc_type: Literal["ip", "domain"]


# --- Splunk ---
class SplunkSearchRequest(BaseModel):
    spl_query: str = Field(..., min_length=3, max_length=4000)
    earliest_time: str = Field(default="-24h", max_length=32)
    latest_time: str = Field(default="now", max_length=32)
    max_results: int = Field(default=50, ge=1, le=500)


class SettingUpdateRequest(BaseModel):
    value: str = Field(..., max_length=1000)


# --- Endpoint Asset Management ---
class EndpointAssetCreate(BaseModel):
    hostname: str = Field(..., min_length=2, max_length=128)
    ip_address: Optional[str] = Field(default=None, max_length=64)
    operating_system: str = Field(default="Windows 11 Pro", max_length=128)
    agent_version: str = Field(default="Sysmon 15.1 + Splunk UF 9.2", max_length=64)
    sysmon_status: Literal["Active", "Inactive", "Degraded"] = "Active"
    forwarder_status: Literal["Online", "Offline", "Degraded"] = "Online"
    monitoring_health: Literal["healthy", "degraded", "critical", "offline"] = "healthy"
    data_source: Literal["simulated", "splunk_live"] = "simulated"
    notes: Optional[str] = Field(default=None, max_length=1000)


class EndpointAssetUpdate(BaseModel):
    ip_address: Optional[str] = Field(default=None, max_length=64)
    operating_system: Optional[str] = Field(default=None, max_length=128)
    agent_version: Optional[str] = Field(default=None, max_length=64)
    sysmon_status: Optional[Literal["Active", "Inactive", "Degraded"]] = None
    forwarder_status: Optional[Literal["Online", "Offline", "Degraded"]] = None
    monitoring_health: Optional[Literal["healthy", "degraded", "critical", "offline"]] = None
    notes: Optional[str] = Field(default=None, max_length=1000)


class EndpointAssetOut(BaseModel):
    id: int
    hostname: str
    ip_address: Optional[str] = None
    operating_system: str
    agent_version: str
    sysmon_status: str
    forwarder_status: str
    monitoring_health: str
    data_source: str
    last_seen: datetime
    notes: Optional[str] = None
    created_at: datetime
    event_count: int = 0
    open_alerts_count: int = 0
    active_incidents_count: int = 0

    model_config = {"from_attributes": True}


# --- Threat Hunting ---
class HuntingSearchRequest(BaseModel):
    query_name: Optional[str] = Field(default=None, max_length=128)
    spl_query: str = Field(default="", max_length=4000)
    ip_address: Optional[str] = Field(default=None, max_length=64)
    username: Optional[str] = Field(default=None, max_length=128)
    hostname: Optional[str] = Field(default=None, max_length=128)
    event_id: Optional[int] = Field(default=None, ge=1, le=65535)
    data_source: Optional[Literal["simulated", "splunk_live"]] = None
    time_range: Literal["1h", "6h", "24h", "7d", "all"] = "24h"
    max_results: int = Field(default=100, ge=1, le=500)


class SavedHuntingQueryCreate(BaseModel):
    name: str = Field(..., min_length=3, max_length=128)
    description: str = Field(..., min_length=3, max_length=1000)
    spl_query: str = Field(..., min_length=3, max_length=4000)
    filters_json: str = Field(default="{}", max_length=2000)


class SavedHuntingQueryOut(BaseModel):
    id: int
    name: str
    description: str
    spl_query: str
    filters_json: str
    created_by: str
    is_template: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class QueryHistoryOut(BaseModel):
    id: int
    query_name: Optional[str] = None
    spl_query: str
    filters_json: str
    executed_by: str
    mode: str
    result_count: int
    duration_ms: int
    executed_at: datetime

    model_config = {"from_attributes": True}


# --- Module B: Attack Simulation Lab ---
class SimulationRunRequest(BaseModel):
    scenario_key: Literal[
        "brute_force_login",
        "suspicious_powershell",
        "unauthorized_account_creation",
        "suspicious_remote_login",
        "privilege_activity",
    ]
    hostname: str = Field(default="WIN-LAB-01", min_length=2, max_length=64)
    username: str = Field(default="j.miller", min_length=2, max_length=64)
    source_ip: str = Field(default="185.220.101.47", min_length=7, max_length=64)
    authorized_lab_mode: Literal["simulated"] = "simulated"


# --- Module C: Playbooks ---
class PlaybookStepTemplate(BaseModel):
    step_order: int = Field(..., ge=1, le=50)
    title: str = Field(..., min_length=2, max_length=255)
    description: str = Field(..., min_length=3, max_length=1000)
    guidance: Optional[str] = Field(default=None, max_length=1000)


class PlaybookCreate(BaseModel):
    playbook_key: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-z0-9_]+$")
    name: str = Field(..., min_length=3, max_length=128)
    description: str = Field(..., min_length=3, max_length=2000)
    alert_type: str = Field(..., min_length=2, max_length=64)
    severity: SeverityType = "high"
    mitre_technique: Optional[str] = Field(default=None, max_length=64)
    steps: List[PlaybookStepTemplate] = Field(..., min_length=1)
    recommended_next_steps: List[str] = Field(default_factory=list)


class PlaybookExecuteRequest(BaseModel):
    alert_id: Optional[int] = None
    incident_id: Optional[int] = None
    analyst_notes: Optional[str] = Field(default=None, max_length=2000)


class PlaybookStepUpdateRequest(BaseModel):
    status: Literal["pending", "in_progress", "completed", "skipped"]
    analyst_notes: Optional[str] = Field(default=None, max_length=2000)


# --- Module E: Backup Restoration ---
class RestoreBackupRequest(BaseModel):
    backup_filename: str = Field(..., min_length=5, max_length=128)
    confirm_overwrite: bool = False

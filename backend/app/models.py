"""SQLAlchemy ORM models for WARDEN SIEM."""

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship
from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(128), unique=True, nullable=False)
    full_name = Column(String(128), nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(32), nullable=False, default="soc_analyst")  # admin, soc_analyst, viewer
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_login = Column(DateTime(timezone=True), nullable=True)


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    event_uid = Column(String(64), unique=True, nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    event_id = Column(Integer, nullable=False, index=True)
    source_type = Column(String(64), nullable=False, default="WindowsSecurity")
    channel = Column(String(128), nullable=False, default="Security")
    hostname = Column(String(128), nullable=False, index=True)
    username = Column(String(128), nullable=False, index=True)
    source_ip = Column(String(64), nullable=True, index=True)
    destination_ip = Column(String(64), nullable=True)
    process_name = Column(String(255), nullable=True)
    command_line = Column(Text, nullable=True)
    parent_process = Column(String(255), nullable=True)
    logon_type = Column(Integer, nullable=True)
    status = Column(String(32), nullable=False, default="info")  # success, failure, info, warning
    severity = Column(String(16), nullable=False, default="low", index=True)
    description = Column(Text, nullable=False)
    raw_log = Column(Text, nullable=False)
    data_source = Column(String(32), nullable=False, default="simulated", index=True)  # simulated | splunk_live
    event_hash = Column(String(64), unique=True, nullable=True, index=True)
    ingested_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id = Column(Integer, primary_key=True, index=True)
    rule_key = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(128), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(16), nullable=False, default="high")
    event_ids = Column(String(128), nullable=False)
    threshold = Column(Integer, nullable=False, default=5)
    time_window_minutes = Column(Integer, nullable=False, default=10)
    enabled = Column(Boolean, default=True, nullable=False)
    mitre_tactic = Column(String(128), nullable=False, default="Initial Access")
    mitre_technique = Column(String(64), nullable=False, default="T1110")
    spl_query = Column(Text, nullable=False)
    condition_keyword = Column(String(255), nullable=True)
    is_custom = Column(Boolean, default=False, nullable=False)
    version = Column(Integer, default=1, nullable=False)
    created_by = Column(String(64), nullable=False, default="system")
    updated_by = Column(String(64), nullable=False, default="system")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_uid = Column(String(64), unique=True, nullable=False, index=True)
    title = Column(String(255), nullable=False)
    rule_key = Column(String(64), nullable=False, index=True)
    severity = Column(String(16), nullable=False, index=True)  # critical, high, medium, low
    status = Column(String(32), nullable=False, default="new", index=True)  # new, acknowledged, investigating, resolved, false_positive
    source_ip = Column(String(64), nullable=True, index=True)
    username = Column(String(128), nullable=True, index=True)
    hostname = Column(String(128), nullable=True, index=True)
    description = Column(Text, nullable=False)
    recommended_steps = Column(Text, nullable=False)  # JSON array of strings
    evidence_event_ids = Column(Text, nullable=False, default="[]")  # JSON array
    data_source = Column(String(32), nullable=False, default="simulated")
    confidence_score = Column(Integer, nullable=False, default=75)
    correlation_group_id = Column(String(64), nullable=True, index=True)
    detected_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    false_positive_reason = Column(Text, nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)

    incident = relationship("Incident", back_populates="alerts")


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_uid = Column(String(64), unique=True, nullable=False, index=True)
    title = Column(String(255), nullable=False)
    severity = Column(String(16), nullable=False, default="high", index=True)
    status = Column(String(32), nullable=False, default="open", index=True)  # open, investigating, contained, resolved, closed
    assigned_to = Column(String(64), nullable=True)
    created_by = Column(String(64), nullable=False)
    summary = Column(Text, nullable=False)
    resolution_notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    alerts = relationship("Alert", back_populates="incident")
    notes = relationship("IncidentNote", back_populates="incident", cascade="all, delete-orphan", order_by="IncidentNote.created_at.desc()")
    timeline = relationship("IncidentTimeline", back_populates="incident", cascade="all, delete-orphan", order_by="IncidentTimeline.timestamp.desc()")


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    author = Column(String(64), nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident = relationship("Incident", back_populates="notes")


class IncidentTimeline(Base):
    __tablename__ = "incident_timeline"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    actor = Column(String(64), nullable=False)
    action = Column(String(128), nullable=False)
    details = Column(Text, nullable=False)
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident = relationship("Incident", back_populates="timeline")


class ThreatIOC(Base):
    __tablename__ = "threat_iocs"

    id = Column(Integer, primary_key=True, index=True)
    indicator = Column(String(255), unique=True, nullable=False, index=True)
    ioc_type = Column(String(32), nullable=False, index=True)  # ip, domain, hash
    threat_level = Column(String(32), nullable=False, default="suspicious")  # malicious, suspicious, clean, unknown
    category = Column(String(128), nullable=False, default="Suspicious Activity")
    source = Column(String(128), nullable=False, default="WARDEN Local Intel")
    confidence = Column(Integer, nullable=False, default=75)
    description = Column(Text, nullable=False)
    hit_count = Column(Integer, nullable=False, default=0)
    first_seen = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), nullable=False, index=True)
    role = Column(String(32), nullable=False, default="anonymous")
    action = Column(String(128), nullable=False, index=True)
    resource_type = Column(String(64), nullable=False)
    resource_id = Column(String(128), nullable=True)
    details = Column(Text, nullable=False)
    ip_address = Column(String(64), nullable=True)
    status = Column(String(32), nullable=False, default="success")
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key = Column(String(64), primary_key=True)
    value = Column(Text, nullable=False)
    description = Column(Text, nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    updated_by = Column(String(64), nullable=False, default="system")


class EndpointAsset(Base):
    __tablename__ = "endpoint_assets"

    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String(128), unique=True, nullable=False, index=True)
    ip_address = Column(String(64), nullable=True)
    operating_system = Column(String(128), nullable=False, default="Windows 11 Pro")
    agent_version = Column(String(64), nullable=False, default="Sysmon 15.1 + Splunk UF 9.2")
    sysmon_status = Column(String(32), nullable=False, default="Active")
    forwarder_status = Column(String(32), nullable=False, default="Online")
    monitoring_health = Column(String(32), nullable=False, default="healthy")  # healthy, degraded, critical, offline
    data_source = Column(String(32), nullable=False, default="simulated")  # simulated | splunk_live
    last_seen = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class SavedHuntingQuery(Base):
    __tablename__ = "saved_hunting_queries"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(128), unique=True, nullable=False)
    description = Column(Text, nullable=False)
    spl_query = Column(Text, nullable=False)
    filters_json = Column(Text, nullable=False, default="{}")
    created_by = Column(String(64), nullable=False, default="system")
    is_template = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class QueryExecutionHistory(Base):
    __tablename__ = "query_execution_history"

    id = Column(Integer, primary_key=True, index=True)
    query_name = Column(String(128), nullable=True)
    spl_query = Column(Text, nullable=False)
    filters_json = Column(Text, nullable=False, default="{}")
    executed_by = Column(String(64), nullable=False)
    mode = Column(String(32), nullable=False, default="simulated_preview")
    result_count = Column(Integer, nullable=False, default=0)
    duration_ms = Column(Integer, nullable=False, default=0)
    executed_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


# --- Module A: Detection Rule Lifecycle Management ---
class DetectionRuleVersion(Base):
    __tablename__ = "detection_rule_versions"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(Integer, ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False, index=True)
    version = Column(Integer, nullable=False)
    name = Column(String(128), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(16), nullable=False)
    event_ids = Column(String(128), nullable=False)
    threshold = Column(Integer, nullable=False)
    time_window_minutes = Column(Integer, nullable=False)
    enabled = Column(Boolean, nullable=False)
    mitre_tactic = Column(String(128), nullable=False)
    mitre_technique = Column(String(64), nullable=False)
    spl_query = Column(Text, nullable=False)
    condition_keyword = Column(String(255), nullable=True)
    modified_by = Column(String(64), nullable=False)
    change_reason = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class DetectionRuleHistory(Base):
    __tablename__ = "detection_rule_history"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(Integer, ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False, index=True)
    version = Column(Integer, nullable=False)
    action = Column(String(64), nullable=False)  # created, updated, enabled, disabled, feedback
    modified_by = Column(String(64), nullable=False)
    changes_summary = Column(Text, nullable=False)
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class DetectionFeedback(Base):
    __tablename__ = "detection_feedback"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(Integer, ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True, index=True)
    verdict = Column(String(32), nullable=False)  # true_positive | false_positive
    reviewer = Column(String(64), nullable=False)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


# --- Module B: Attack Simulation Lab ---
class SimulationRun(Base):
    __tablename__ = "simulation_runs"

    id = Column(Integer, primary_key=True, index=True)
    simulation_uid = Column(String(64), unique=True, nullable=False, index=True)
    scenario_key = Column(String(64), nullable=False, index=True)
    scenario_name = Column(String(128), nullable=False)
    scenario_description = Column(Text, nullable=False)
    severity = Column(String(16), nullable=False, default="high")
    status = Column(String(32), nullable=False, default="running")  # running, completed, cancelled, failed
    hostname = Column(String(128), nullable=False)
    username = Column(String(128), nullable=False)
    source_ip = Column(String(64), nullable=False)
    initiated_by = Column(String(64), nullable=False)
    data_source = Column(String(32), nullable=False, default="simulated")
    events_generated_count = Column(Integer, nullable=False, default=0)
    alerts_triggered_count = Column(Integer, nullable=False, default=0)
    evaluated_rule_key = Column(String(64), nullable=True)
    detection_result = Column(Text, nullable=True)
    generated_alert_uids = Column(Text, nullable=False, default="[]")
    mitre_technique = Column(String(64), nullable=True)
    recommendations = Column(Text, nullable=False, default="[]")
    workflow_steps = Column(Text, nullable=False, default="[]")
    duration_ms = Column(Integer, nullable=False, default=0)
    started_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    events = relationship("SimulationEvent", back_populates="simulation", cascade="all, delete-orphan")


class SimulationEvent(Base):
    __tablename__ = "simulation_events"

    id = Column(Integer, primary_key=True, index=True)
    simulation_id = Column(Integer, ForeignKey("simulation_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    event_uid = Column(String(64), nullable=False)
    event_id = Column(Integer, nullable=False)
    source_type = Column(String(64), nullable=False)
    hostname = Column(String(128), nullable=False)
    username = Column(String(128), nullable=False)
    source_ip = Column(String(64), nullable=True)
    severity = Column(String(16), nullable=False)
    description = Column(Text, nullable=False)
    data_source = Column(String(32), nullable=False, default="simulated")
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    simulation = relationship("SimulationRun", back_populates="events")


# --- Module C: SOC Investigation Playbook Automation ---
class Playbook(Base):
    __tablename__ = "playbooks"

    id = Column(Integer, primary_key=True, index=True)
    playbook_key = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(128), nullable=False)
    description = Column(Text, nullable=False)
    alert_type = Column(String(64), nullable=False, index=True)
    severity = Column(String(16), nullable=False, default="high")
    mitre_technique = Column(String(64), nullable=True)
    steps_json = Column(Text, nullable=False, default="[]")  # JSON array of {step_order, title, description, guidance}
    recommended_next_steps = Column(Text, nullable=False, default="[]")
    is_builtin = Column(Boolean, default=True, nullable=False)
    created_by = Column(String(64), nullable=False, default="system")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class PlaybookExecution(Base):
    __tablename__ = "playbook_executions"

    id = Column(Integer, primary_key=True, index=True)
    execution_uid = Column(String(64), unique=True, nullable=False, index=True)
    playbook_id = Column(Integer, ForeignKey("playbooks.id", ondelete="CASCADE"), nullable=False, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True)
    executed_by = Column(String(64), nullable=False)
    status = Column(String(32), nullable=False, default="in_progress")  # in_progress, completed
    analyst_notes = Column(Text, nullable=True)
    evidence_summary_json = Column(Text, nullable=False, default="[]")
    timeline_json = Column(Text, nullable=False, default="[]")
    started_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    playbook = relationship("Playbook")
    steps = relationship(
        "PlaybookStepExecution",
        back_populates="execution",
        cascade="all, delete-orphan",
        order_by="PlaybookStepExecution.step_order.asc()",
    )


class PlaybookStepExecution(Base):
    __tablename__ = "playbook_step_executions"

    id = Column(Integer, primary_key=True, index=True)
    execution_id = Column(Integer, ForeignKey("playbook_executions.id", ondelete="CASCADE"), nullable=False, index=True)
    step_order = Column(Integer, nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    guidance = Column(Text, nullable=True)
    status = Column(String(32), nullable=False, default="pending")  # pending, in_progress, completed, skipped
    analyst_notes = Column(Text, nullable=True)
    completed_by = Column(String(64), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    execution = relationship("PlaybookExecution", back_populates="steps")

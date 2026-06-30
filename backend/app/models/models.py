"""
ONGC Cybersecurity Platform - Database ORM Models
===================================================
SQLAlchemy ORM models representing the core data entities:
  - NormalizedLog: Unified log format across IT/OT sources
  - Asset: Network assets (servers, PLCs, workstations, etc.)
  - Incident: Correlated security incidents
  - CorrelationRule: Detection rules for attack chain identification
  - AttackChain: Reconstructed attack paths
  - RASPAlert: Runtime Application Self-Protection alerts
  - Prediction: AI-generated threat predictions
"""

import uuid
from datetime import datetime
from sqlalchemy import (
    Column, String, Integer, Float, DateTime, Text, Boolean,
    ForeignKey, JSON, Enum as SAEnum, Index
)
from sqlalchemy.dialects.postgresql import UUID, JSONB, ARRAY
from sqlalchemy.orm import relationship
from ..core.database import Base
import enum


# ═══════════════════════════════════════════════════════════════════
# Enumerations
# ═══════════════════════════════════════════════════════════════════

class Severity(str, enum.Enum):
    """Log severity levels aligned with syslog."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class LogSource(str, enum.Enum):
    """Categorization of log source domains."""
    # IT Sources
    WINDOWS_EVENT = "windows_event"
    ACTIVE_DIRECTORY = "active_directory"
    VPN = "vpn"
    FIREWALL = "firewall"
    LINUX_AUTH = "linux_auth"
    WEB_SERVER = "web_server"
    DATABASE = "database"
    RASP = "rasp"
    # OT Sources
    SCADA = "scada"
    HISTORIAN = "historian"
    HMI = "hmi"
    ENGINEERING_WS = "engineering_workstation"
    PLC = "plc"
    IEC104 = "iec104"
    MODBUS = "modbus"
    MMS = "mms"
    OT_IDS = "ot_ids"


class AssetType(str, enum.Enum):
    """Types of assets in IT/OT environment."""
    SERVER = "server"
    WORKSTATION = "workstation"
    FIREWALL = "firewall"
    ROUTER = "router"
    SWITCH = "switch"
    VPN_GATEWAY = "vpn_gateway"
    JUMP_SERVER = "jump_server"
    DOMAIN_CONTROLLER = "domain_controller"
    WEB_SERVER = "web_server"
    DATABASE_SERVER = "database_server"
    SCADA_SERVER = "scada_server"
    HISTORIAN = "historian"
    HMI = "hmi"
    ENGINEERING_WS = "engineering_workstation"
    PLC = "plc"
    RTU = "rtu"
    RELAY = "relay"
    IED = "ied"


class IncidentStatus(str, enum.Enum):
    """Incident lifecycle states."""
    NEW = "new"
    INVESTIGATING = "investigating"
    CONFIRMED = "confirmed"
    MITIGATED = "mitigated"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class AttackTechnique(str, enum.Enum):
    """MITRE ATT&CK-aligned attack technique categories."""
    LATERAL_MOVEMENT = "lateral_movement"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    PLC_MODIFICATION = "plc_modification"
    PERSISTENCE = "persistence"
    EXFILTRATION = "exfiltration"
    INITIAL_ACCESS = "initial_access"
    CREDENTIAL_ACCESS = "credential_access"
    COMMAND_AND_CONTROL = "command_and_control"
    IMPACT = "impact"
    RECONNAISSANCE = "reconnaissance"


# ═══════════════════════════════════════════════════════════════════
# ORM Models
# ═══════════════════════════════════════════════════════════════════

class NormalizedLog(Base):
    """
    Unified log format for all IT and OT log sources.
    Every incoming log is normalized into this schema before correlation.
    """
    __tablename__ = "normalized_logs"
    __table_args__ = (
        Index("idx_logs_timestamp", "timestamp"),
        Index("idx_logs_source", "source"),
        Index("idx_logs_severity", "severity"),
        Index("idx_logs_username", "username"),
        Index("idx_logs_src_ip", "src_ip"),
        Index("idx_logs_event_type", "event_type"),
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp = Column(DateTime, nullable=False, index=True, default=datetime.utcnow)
    source = Column(String(50), nullable=False)        # Log source category
    username = Column(String(100), nullable=True)       # Associated user
    asset = Column(String(200), nullable=True)          # Asset hostname or ID
    event_type = Column(String(100), nullable=False)    # Event classification
    severity = Column(String(20), nullable=False, default="info")
    message = Column(Text, nullable=False)              # Human-readable description
    src_ip = Column(String(45), nullable=True)          # Source IP (v4/v6)
    dst_ip = Column(String(45), nullable=True)          # Destination IP
    raw_log = Column(JSONB, nullable=True)              # Original log payload
    device = Column(String(200), nullable=True)         # Source device identifier
    scenario_id = Column(String(50), nullable=True)     # Attack scenario tag
    correlated = Column(Boolean, default=False)         # Whether processed by correlator
    incident_id = Column(UUID(as_uuid=True), ForeignKey("incidents.id"), nullable=True)

    # Relationship
    incident = relationship("Incident", back_populates="logs")

    def to_dict(self):
        return {
            "id": str(self.id),
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source": self.source,
            "username": self.username,
            "asset": self.asset,
            "event_type": self.event_type,
            "severity": self.severity,
            "message": self.message,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "device": self.device,
            "scenario_id": self.scenario_id,
            "correlated": self.correlated,
            "incident_id": str(self.incident_id) if self.incident_id else None,
        }


class Asset(Base):
    """
    Represents a network asset in the IT/OT infrastructure.
    Assets are nodes in the attack graph and are mapped to log entries.
    """
    __tablename__ = "assets"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    hostname = Column(String(200), unique=True, nullable=False)
    ip_address = Column(String(45), nullable=False)
    asset_type = Column(String(50), nullable=False)
    zone = Column(String(50), nullable=False)           # IT, OT, DMZ
    criticality = Column(String(20), default="medium")  # low, medium, high, critical
    os_info = Column(String(200), nullable=True)
    location = Column(String(200), nullable=True)
    description = Column(Text, nullable=True)
    risk_score = Column(Float, default=0.0)             # Computed risk score (0-100)
    connected_assets = Column(ARRAY(String), nullable=True)  # Adjacent assets
    last_seen = Column(DateTime, default=datetime.utcnow)
    is_active = Column(Boolean, default=True)

    def to_dict(self):
        return {
            "id": str(self.id),
            "hostname": self.hostname,
            "ip_address": self.ip_address,
            "asset_type": self.asset_type,
            "zone": self.zone,
            "criticality": self.criticality,
            "os_info": self.os_info,
            "location": self.location,
            "description": self.description,
            "risk_score": self.risk_score,
            "connected_assets": self.connected_assets,
            "is_active": self.is_active,
        }


class Incident(Base):
    """
    A correlated security incident composed of multiple related log events.
    Generated by the correlation engine when attack patterns are detected.
    """
    __tablename__ = "incidents"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title = Column(String(300), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False, default="medium")
    status = Column(String(30), default="new")
    risk_score = Column(Float, default=0.0)             # 0-100
    affected_assets = Column(ARRAY(String), nullable=True)
    affected_users = Column(ARRAY(String), nullable=True)
    attack_techniques = Column(ARRAY(String), nullable=True)  # MITRE ATT&CK
    scenario_type = Column(String(100), nullable=True)  # Attack scenario classification
    timeline_start = Column(DateTime, nullable=True)
    timeline_end = Column(DateTime, nullable=True)
    predicted_next_step = Column(String(200), nullable=True)
    correlation_rule = Column(String(200), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relationships
    logs = relationship("NormalizedLog", back_populates="incident", lazy="selectin")

    def to_dict(self):
        return {
            "id": str(self.id),
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "status": self.status,
            "risk_score": self.risk_score,
            "affected_assets": self.affected_assets,
            "affected_users": self.affected_users,
            "attack_techniques": self.attack_techniques,
            "scenario_type": self.scenario_type,
            "timeline_start": self.timeline_start.isoformat() if self.timeline_start else None,
            "timeline_end": self.timeline_end.isoformat() if self.timeline_end else None,
            "predicted_next_step": self.predicted_next_step,
            "correlation_rule": self.correlation_rule,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "log_count": len(self.logs) if self.logs else 0,
        }


class CorrelationRule(Base):
    """
    Rule definitions for the correlation engine.
    Each rule defines a pattern of events that constitute an attack chain.
    """
    __tablename__ = "correlation_rules"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(200), unique=True, nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(20), default="high")
    event_sequence = Column(JSONB, nullable=False)       # Ordered event patterns
    time_window_seconds = Column(Integer, default=600)   # Max time between first/last event
    min_events = Column(Integer, default=2)
    enabled = Column(Boolean, default=True)
    attack_type = Column(String(100), nullable=True)
    mitre_techniques = Column(ARRAY(String), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": str(self.id),
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "event_sequence": self.event_sequence,
            "time_window_seconds": self.time_window_seconds,
            "min_events": self.min_events,
            "enabled": self.enabled,
            "attack_type": self.attack_type,
            "mitre_techniques": self.mitre_techniques,
        }


class RASPAlert(Base):
    """
    Runtime Application Self-Protection alerts.
    Captures application-layer attacks detected in real time.
    """
    __tablename__ = "rasp_alerts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp = Column(DateTime, default=datetime.utcnow)
    attack_type = Column(String(100), nullable=False)    # sqli, cmdi, path_traversal, etc.
    severity = Column(String(20), default="high")
    source_ip = Column(String(45), nullable=True)
    target_endpoint = Column(String(500), nullable=True)
    payload = Column(Text, nullable=True)                # Attack payload
    blocked = Column(Boolean, default=True)
    username = Column(String(100), nullable=True)
    user_agent = Column(String(500), nullable=True)
    request_method = Column(String(10), nullable=True)
    response_code = Column(Integer, nullable=True)
    details = Column(JSONB, nullable=True)
    fed_to_correlator = Column(Boolean, default=False)

    def to_dict(self):
        return {
            "id": str(self.id),
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "attack_type": self.attack_type,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "target_endpoint": self.target_endpoint,
            "payload": self.payload,
            "blocked": self.blocked,
            "username": self.username,
            "request_method": self.request_method,
            "response_code": self.response_code,
        }


class Prediction(Base):
    """
    AI-generated threat predictions.
    Stores the output of the ML models predicting attacker next actions.
    """
    __tablename__ = "predictions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id = Column(UUID(as_uuid=True), ForeignKey("incidents.id"), nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    input_events = Column(JSONB, nullable=True)          # Events used for prediction
    predictions = Column(JSONB, nullable=False)          # {technique: probability}
    top_prediction = Column(String(100), nullable=False)
    confidence = Column(Float, nullable=False)
    model_version = Column(String(50), default="1.0")
    recommended_action = Column(Text, nullable=True)

    def to_dict(self):
        return {
            "id": str(self.id),
            "incident_id": str(self.incident_id) if self.incident_id else None,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "predictions": self.predictions,
            "top_prediction": self.top_prediction,
            "confidence": self.confidence,
            "model_version": self.model_version,
            "recommended_action": self.recommended_action,
        }

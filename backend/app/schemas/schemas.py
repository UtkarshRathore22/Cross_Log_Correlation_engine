"""
ONGC Cybersecurity Platform - Pydantic Schemas
================================================
Request/response schemas for API validation and serialization.
"""

from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
from uuid import UUID


# ═══════════════════════════════════════════════════════════════════
# Log Schemas
# ═══════════════════════════════════════════════════════════════════

class NormalizedLogBase(BaseModel):
    """Base schema for normalized log entries."""
    timestamp: datetime
    source: str
    username: Optional[str] = None
    asset: Optional[str] = None
    event_type: str
    severity: str = "info"
    message: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    device: Optional[str] = None
    scenario_id: Optional[str] = None


class NormalizedLogCreate(NormalizedLogBase):
    """Schema for creating a new log entry."""
    raw_log: Optional[Dict[str, Any]] = None


class NormalizedLogResponse(NormalizedLogBase):
    """Schema for log entry API responses."""
    id: UUID
    correlated: bool = False
    incident_id: Optional[UUID] = None

    class Config:
        from_attributes = True


class LogQueryParams(BaseModel):
    """Query parameters for log search/filtering."""
    source: Optional[str] = None
    severity: Optional[str] = None
    username: Optional[str] = None
    event_type: Optional[str] = None
    src_ip: Optional[str] = None
    asset: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    search: Optional[str] = None
    limit: int = Field(default=100, le=1000)
    offset: int = 0


# ═══════════════════════════════════════════════════════════════════
# Asset Schemas
# ═══════════════════════════════════════════════════════════════════

class AssetBase(BaseModel):
    hostname: str
    ip_address: str
    asset_type: str
    zone: str
    criticality: str = "medium"
    os_info: Optional[str] = None
    location: Optional[str] = None
    description: Optional[str] = None


class AssetCreate(AssetBase):
    connected_assets: Optional[List[str]] = None


class AssetResponse(AssetBase):
    id: UUID
    risk_score: float = 0.0
    connected_assets: Optional[List[str]] = None
    is_active: bool = True

    class Config:
        from_attributes = True


# ═══════════════════════════════════════════════════════════════════
# Incident Schemas
# ═══════════════════════════════════════════════════════════════════

class IncidentBase(BaseModel):
    title: str
    description: str
    severity: str = "medium"


class IncidentCreate(IncidentBase):
    affected_assets: Optional[List[str]] = None
    affected_users: Optional[List[str]] = None
    attack_techniques: Optional[List[str]] = None
    scenario_type: Optional[str] = None
    correlation_rule: Optional[str] = None


class IncidentResponse(IncidentBase):
    id: UUID
    status: str = "new"
    risk_score: float = 0.0
    affected_assets: Optional[List[str]] = None
    affected_users: Optional[List[str]] = None
    attack_techniques: Optional[List[str]] = None
    scenario_type: Optional[str] = None
    timeline_start: Optional[datetime] = None
    timeline_end: Optional[datetime] = None
    predicted_next_step: Optional[str] = None
    correlation_rule: Optional[str] = None
    created_at: Optional[datetime] = None
    log_count: int = 0

    class Config:
        from_attributes = True


class IncidentTimeline(BaseModel):
    """Timeline entry for incident visualization."""
    timestamp: datetime
    event_type: str
    source: str
    asset: Optional[str] = None
    message: str
    severity: str


# ═══════════════════════════════════════════════════════════════════
# Correlation Schemas
# ═══════════════════════════════════════════════════════════════════

class CorrelationRuleBase(BaseModel):
    name: str
    description: Optional[str] = None
    severity: str = "high"
    event_sequence: List[Dict[str, Any]]
    time_window_seconds: int = 600
    min_events: int = 2


class CorrelationRuleCreate(CorrelationRuleBase):
    attack_type: Optional[str] = None
    mitre_techniques: Optional[List[str]] = None


class CorrelationRuleResponse(CorrelationRuleBase):
    id: UUID
    enabled: bool = True
    attack_type: Optional[str] = None
    mitre_techniques: Optional[List[str]] = None

    class Config:
        from_attributes = True


class CorrelationResult(BaseModel):
    """Result of running a correlation rule."""
    rule_name: str
    matched_events: List[Dict[str, Any]]
    risk_score: float
    attack_chain: List[str]
    recommendation: str


# ═══════════════════════════════════════════════════════════════════
# RASP Schemas
# ═══════════════════════════════════════════════════════════════════

class RASPAlertBase(BaseModel):
    attack_type: str
    severity: str = "high"
    source_ip: Optional[str] = None
    target_endpoint: Optional[str] = None
    payload: Optional[str] = None


class RASPAlertCreate(RASPAlertBase):
    username: Optional[str] = None
    user_agent: Optional[str] = None
    request_method: Optional[str] = None
    details: Optional[Dict[str, Any]] = None


class RASPAlertResponse(RASPAlertBase):
    id: UUID
    timestamp: datetime
    blocked: bool = True
    username: Optional[str] = None
    request_method: Optional[str] = None
    response_code: Optional[int] = None

    class Config:
        from_attributes = True


# ═══════════════════════════════════════════════════════════════════
# Prediction Schemas
# ═══════════════════════════════════════════════════════════════════

class PredictionRequest(BaseModel):
    """Input for the AI prediction engine."""
    event_sequence: List[Dict[str, Any]]
    incident_id: Optional[UUID] = None


class PredictionResponse(BaseModel):
    """AI prediction output."""
    id: UUID
    incident_id: Optional[UUID] = None
    timestamp: datetime
    predictions: Dict[str, float]  # technique -> probability
    top_prediction: str
    confidence: float
    model_version: str
    recommended_action: Optional[str] = None

    class Config:
        from_attributes = True


# ═══════════════════════════════════════════════════════════════════
# Attack Graph Schemas
# ═══════════════════════════════════════════════════════════════════

class AttackGraphNode(BaseModel):
    """Node in the attack graph."""
    id: str
    label: str
    node_type: str  # user, asset, event
    severity: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None


class AttackGraphEdge(BaseModel):
    """Edge connecting two nodes in the attack graph."""
    source: str
    target: str
    label: str
    timestamp: Optional[datetime] = None
    weight: float = 1.0


class AttackGraphResponse(BaseModel):
    """Complete attack graph for visualization."""
    nodes: List[AttackGraphNode]
    edges: List[AttackGraphEdge]
    scenarios: List[str]


# ═══════════════════════════════════════════════════════════════════
# Dashboard Schemas
# ═══════════════════════════════════════════════════════════════════

class DashboardStats(BaseModel):
    """Aggregated dashboard statistics."""
    total_events: int = 0
    total_incidents: int = 0
    critical_incidents: int = 0
    high_incidents: int = 0
    active_threats: int = 0
    rasp_alerts: int = 0
    assets_at_risk: int = 0
    avg_risk_score: float = 0.0
    severity_distribution: Dict[str, int] = {}
    source_distribution: Dict[str, int] = {}
    events_timeline: List[Dict[str, Any]] = []
    recent_incidents: List[Dict[str, Any]] = []
    top_attacked_assets: List[Dict[str, Any]] = []
    prediction_summary: Dict[str, float] = {}

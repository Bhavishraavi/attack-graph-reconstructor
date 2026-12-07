"""Pydantic v2 schemas for normalized multi-cloud events, causal graphs, kill chains, and benchmarks."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class LogSource(str, Enum):
    NGINX = "nginx"
    AUTH_LOG = "auth_log"
    CLOUDTRAIL = "cloudtrail"
    K8S_AUDIT = "k8s_audit"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EntityType(str, Enum):
    EXTERNAL_IP = "external_ip"
    INTERNAL_IP = "internal_ip"
    WEB_ENDPOINT = "web_endpoint"
    HOST = "host"
    LINUX_USER = "linux_user"
    IAM_IDENTITY = "iam_identity"
    K8S_SA = "k8s_service_account"
    K8S_RESOURCE = "k8s_resource"
    DATA_STORE = "data_store"


class NormalizedEvent(BaseModel):
    event_id: str
    timestamp_utc: str
    source: LogSource
    actor: str
    actor_type: EntityType
    target: str
    target_type: EntityType
    action: str
    outcome: str = "success"  # success | failure
    src_ip: str | None = None
    severity: Severity = Severity.INFO
    tactic: str = ""
    technique_id: str = ""
    risk_score: float = 0.0
    suspicious: bool = False
    summary: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class AttackNode(BaseModel):
    node_id: str
    label: str
    entity_type: EntityType
    sources_seen: list[LogSource] = Field(default_factory=list)
    max_severity: Severity = Severity.INFO
    risk_score: float = 0.0
    is_patient_zero: bool = False
    is_crown_jewel: bool = False


class AttackEdge(BaseModel):
    edge_id: str
    source_node: str
    target_node: str
    timestamp_utc: str
    source_log: LogSource
    action: str
    tactic: str
    technique_id: str
    severity: Severity
    weight: float
    evidence: str


class KillChainPath(BaseModel):
    chain_id: str
    nodes: list[str]
    edges: list[str]
    tactics: list[str]
    total_risk: float
    start_time_utc: str
    end_time_utc: str
    summary: str


class ChokePoint(BaseModel):
    node_id: str
    betweenness_hits: int
    severity: Severity
    recommended_action: str


class IncidentReport(BaseModel):
    campaign_name: str = "incident_analysis"
    total_events_ingested: int
    suspicious_events_correlated: int
    compromise_detected: bool
    blast_radius_score: float
    patient_zero: list[str] = Field(default_factory=list)
    crown_jewels_reached: list[str] = Field(default_factory=list)
    tactics_observed: list[str] = Field(default_factory=list)
    techniques_observed: list[str] = Field(default_factory=list)
    nodes: list[AttackNode] = Field(default_factory=list)
    edges: list[AttackEdge] = Field(default_factory=list)
    kill_chains: list[KillChainPath] = Field(default_factory=list)
    timeline: list[NormalizedEvent] = Field(default_factory=list)
    choke_points: list[ChokePoint] = Field(default_factory=list)


class BenchmarkCampaignResult(BaseModel):
    campaign_id: str
    expected_compromise: bool
    detected_compromise: bool
    expected_stages: list[str]
    detected_tactics: list[str]
    expected_crown_jewels: list[str]
    detected_crown_jewels: list[str]
    stage_recall: float
    passed: bool
    events_processed: int
    latency_ms: float


class BenchmarkSummary(BaseModel):
    total_campaigns: int
    attack_campaigns: int
    benign_campaigns: int
    campaign_recall: float
    campaign_precision: float
    false_positive_rate: float
    avg_stage_recall: float
    total_events_processed: int
    throughput_events_per_sec: float
    campaigns: list[BenchmarkCampaignResult]

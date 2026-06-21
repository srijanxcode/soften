"""
Pydantic models for risk scoring and incident detection.
"""
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum


class RiskLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class RiskCategory(str, Enum):
    PRIVILEGE_RISK = "privilege_risk"
    PLATFORM_RISK = "platform_risk"
    DORMANCY_RISK = "dormancy_risk"
    TOKEN_RISK = "token_risk"
    BEHAVIORAL_RISK = "behavioral_risk"
    CREEP_RISK = "privilege_creep"
    CROSS_PLATFORM_RISK = "cross_platform_risk"


class RiskFactor(BaseModel):
    """Individual risk factor contributing to overall score."""
    category: RiskCategory
    score: float  # 0-100
    weight: float = 1.0
    description: str
    details: Dict[str, Any] = {}


class RiskProfile(BaseModel):
    """Complete risk profile for a unified identity."""
    identity_id: str
    display_name: str
    overall_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.LOW
    factors: List[RiskFactor] = []
    effective_privileges: List[str] = []
    hidden_paths: List[Dict[str, Any]] = []
    ai_narrative: str = ""
    recommendations: List[str] = []
    last_assessed: datetime = None


class IncidentType(str, Enum):
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DORMANT_ADMIN = "dormant_admin"
    OFFBOARDING_FAILURE = "offboarding_failure"
    TOKEN_MISUSE = "token_misuse"
    CROSS_PLATFORM_ABUSE = "cross_platform_abuse"
    BEHAVIORAL_ANOMALY = "behavioral_anomaly"
    HIDDEN_PRIVILEGE_PATH = "hidden_privilege_path"


class IncidentSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Incident(BaseModel):
    """Security incident grouping related events."""
    incident_id: str
    title: str
    incident_type: IncidentType
    severity: IncidentSeverity
    affected_identities: List[str] = []
    affected_platforms: List[str] = []
    description: str
    evidence: List[Dict[str, Any]] = []
    recommendations: List[str] = []
    created_at: datetime
    status: str = "open"
    ai_explanation: str = ""


class DashboardSummary(BaseModel):
    """Dashboard overview data."""
    total_users: int = 0
    total_admins: int = 0
    total_service_accounts: int = 0
    high_risk_identities: int = 0
    critical_incidents: int = 0
    total_platforms: int = 5
    risk_distribution: Dict[str, int] = {}
    platform_distribution: Dict[str, int] = {}
    top_risks: List[Dict[str, Any]] = []
    recent_incidents: List[Dict[str, Any]] = []
    privilege_creep_trends: List[Dict[str, Any]] = []
    anomaly_count: int = 0

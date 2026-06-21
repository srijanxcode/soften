"""
Identity Service — orchestrates all engines and provides unified API.
"""
from typing import Dict, List, Any, Optional
from datetime import datetime
from app.data.generator import get_synthetic_data
from app.engines.correlation import CorrelationEngine
from app.engines.graph import IdentityGraphBuilder
from app.engines.risk import RiskScoringEngine
from app.engines.anomaly import AnomalyDetectionEngine
from app.engines.incidents import IncidentDetectionEngine
from app.services.ai_service import AIExplanationService
from app.models.identity import UnifiedIdentity
from app.models.risk import DashboardSummary, RiskProfile, Incident


class IdentityService:
    """Main service orchestrating all identity risk analysis."""

    def __init__(self):
        self._initialized = False
        self.identities = []
        self.groups = []
        self.access_events = []
        self.api_tokens = []
        self.correlation_engine = None
        self.graph_builder = None
        self.risk_engine = None
        self.anomaly_engine = None
        self.incident_engine = None
        self.ai_service = AIExplanationService()
        self.risk_profiles = {}
        self.anomaly_results = {}
        self.incidents = []

    def initialize(self):
        """Initialize all engines with synthetic data."""
        if self._initialized:
            return

        # Generate synthetic data
        data = get_synthetic_data()
        self.identities = data["identities"]
        self.groups = data["groups"]
        self.access_events = data["access_events"]
        self.api_tokens = data["api_tokens"]

        # Initialize engines
        self.correlation_engine = CorrelationEngine(self.identities)
        self.graph_builder = IdentityGraphBuilder(self.identities, self.groups)

        # Compute effective privileges
        effective_privs = {}
        for identity in self.identities:
            effective_privs[identity.identity_id] = self.graph_builder.get_effective_privileges(identity.identity_id)

        # Risk scoring
        self.risk_engine = RiskScoringEngine(
            self.identities, self.api_tokens, self.access_events, effective_privs
        )
        self.risk_profiles = self.risk_engine.compute_all()

        # Update identities with risk scores
        for identity in self.identities:
            profile = self.risk_profiles.get(identity.identity_id)
            if profile:
                identity.risk_score = profile.overall_score
                identity.risk_level = profile.risk_level.value

        # Anomaly detection
        self.anomaly_engine = AnomalyDetectionEngine(
            self.identities, self.access_events, self.api_tokens
        )
        self.anomaly_results = self.anomaly_engine.detect_anomalies()

        # Update identities with anomaly results
        for identity in self.identities:
            result = self.anomaly_results.get(identity.identity_id, {})
            identity.anomaly_score = result.get("anomaly_score", 0)
            identity.is_anomalous = result.get("is_anomalous", False)

        # Incident detection
        self.incident_engine = IncidentDetectionEngine(
            self.identities, self.risk_profiles, self.anomaly_results
        )
        self.incidents = self.incident_engine.detect_all()

        # Generate AI explanations for incidents
        for incident in self.incidents:
            incident.ai_explanation = self.ai_service.generate_incident_explanation(incident)

        # Generate AI narratives for high-risk profiles
        identity_map = {i.identity_id: i for i in self.identities}
        for uid, profile in self.risk_profiles.items():
            if profile.overall_score >= 40:
                identity = identity_map.get(uid)
                if identity:
                    profile.ai_narrative = self.ai_service.generate_risk_narrative(identity, profile)
                    profile.recommendations = self.ai_service.generate_recommendations(identity, profile)

        self._initialized = True

    # ─── Dashboard ───

    def get_dashboard_summary(self) -> DashboardSummary:
        self.initialize()
        risk_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for profile in self.risk_profiles.values():
            risk_dist[profile.risk_level.value] = risk_dist.get(profile.risk_level.value, 0) + 1

        platform_dist = self.correlation_engine.get_cross_platform_summary()["platform_distribution"]

        top_risks = sorted(self.risk_profiles.values(), key=lambda p: p.overall_score, reverse=True)[:10]
        top_risks_data = [{"identity_id": p.identity_id, "display_name": p.display_name,
                           "risk_score": p.overall_score, "risk_level": p.risk_level.value}
                          for p in top_risks]

        recent_incidents = [{"incident_id": i.incident_id, "title": i.title,
                             "severity": i.severity.value, "type": i.incident_type.value,
                             "created_at": str(i.created_at)}
                            for i in sorted(self.incidents, key=lambda x: x.created_at, reverse=True)[:10]]

        return DashboardSummary(
            total_users=sum(1 for i in self.identities if i.account_type.value == "user"),
            total_admins=sum(1 for i in self.identities if i.admin_count > 0),
            total_service_accounts=sum(1 for i in self.identities if i.account_type.value == "service_account"),
            high_risk_identities=risk_dist.get("critical", 0) + risk_dist.get("high", 0),
            critical_incidents=sum(1 for i in self.incidents if i.severity.value == "critical"),
            risk_distribution=risk_dist,
            platform_distribution=platform_dist,
            top_risks=top_risks_data,
            recent_incidents=recent_incidents,
            anomaly_count=sum(1 for r in self.anomaly_results.values() if r.get("is_anomalous")),
        )

    # ─── Identities ───

    def get_all_identities(self, page: int = 1, per_page: int = 20,
                           risk_level: Optional[str] = None,
                           platform: Optional[str] = None,
                           search: Optional[str] = None) -> Dict:
        self.initialize()
        filtered = self.identities

        if risk_level:
            filtered = [i for i in filtered if i.risk_level == risk_level]
        if platform:
            filtered = [i for i in filtered if any(a.platform.value == platform for a in i.accounts)]
        if search:
            search_lower = search.lower()
            filtered = [i for i in filtered if search_lower in i.display_name.lower() or search_lower in i.email.lower()]

        # Sort by risk score descending
        filtered.sort(key=lambda x: x.risk_score, reverse=True)
        total = len(filtered)
        start = (page - 1) * per_page
        end = start + per_page

        return {
            "items": [self._identity_to_dict(i) for i in filtered[start:end]],
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": (total + per_page - 1) // per_page,
        }

    def get_identity(self, identity_id: str) -> Optional[Dict]:
        self.initialize()
        identity = next((i for i in self.identities if i.identity_id == identity_id), None)
        if not identity:
            return None
        result = self._identity_to_dict(identity)
        profile = self.risk_profiles.get(identity_id)
        if profile:
            result["risk_profile"] = {
                "overall_score": profile.overall_score,
                "risk_level": profile.risk_level.value,
                "factors": [{"category": f.category.value, "score": f.score,
                             "weight": f.weight, "description": f.description,
                             "details": f.details} for f in profile.factors],
                "effective_privileges": profile.effective_privileges,
                "ai_narrative": profile.ai_narrative,
                "recommendations": profile.recommendations,
            }
        anomaly = self.anomaly_results.get(identity_id, {})
        result["anomaly"] = anomaly
        return result

    def _identity_to_dict(self, i: UnifiedIdentity) -> Dict:
        return {
            "identity_id": i.identity_id,
            "display_name": i.display_name,
            "email": i.email,
            "department": i.department,
            "title": i.title,
            "account_type": i.account_type.value,
            "platform_count": i.platform_count,
            "total_roles": i.total_roles,
            "total_permissions": i.total_permissions,
            "admin_count": i.admin_count,
            "is_high_privilege": i.is_high_privilege,
            "risk_score": i.risk_score,
            "risk_level": i.risk_level,
            "anomaly_score": i.anomaly_score,
            "is_anomalous": i.is_anomalous,
            "accounts": [
                {
                    "account_id": a.account_id,
                    "platform": a.platform.value,
                    "username": a.username,
                    "status": a.status.value,
                    "roles": a.roles,
                    "groups": a.groups,
                    "permissions": a.permissions,
                    "is_admin": a.is_admin,
                    "mfa_enabled": a.mfa_enabled,
                    "last_login": str(a.last_login) if a.last_login else None,
                }
                for a in i.accounts
            ],
        }

    # ─── Graph ───

    def get_identity_graph(self, identity_id: str, depth: int = 3) -> Dict:
        self.initialize()
        return self.graph_builder.get_subgraph_for_identity(identity_id, depth)

    def get_full_graph(self) -> Dict:
        self.initialize()
        return self.graph_builder.get_full_graph_summary()

    def get_hidden_paths(self, identity_id: str) -> List:
        self.initialize()
        return self.graph_builder.find_hidden_admin_paths(identity_id)

    # ─── Risk ───

    def get_risk_rankings(self, limit: int = 50) -> List[Dict]:
        self.initialize()
        sorted_profiles = sorted(self.risk_profiles.values(), key=lambda p: p.overall_score, reverse=True)[:limit]
        return [{"identity_id": p.identity_id, "display_name": p.display_name,
                 "risk_score": p.overall_score, "risk_level": p.risk_level.value,
                 "factors": [{"category": f.category.value, "score": f.score} for f in p.factors]}
                for p in sorted_profiles]

    def get_risk_profile(self, identity_id: str) -> Optional[Dict]:
        self.initialize()
        profile = self.risk_profiles.get(identity_id)
        if not profile:
            return None
        return {
            "identity_id": profile.identity_id,
            "display_name": profile.display_name,
            "overall_score": profile.overall_score,
            "risk_level": profile.risk_level.value,
            "factors": [{"category": f.category.value, "score": f.score,
                         "weight": f.weight, "description": f.description,
                         "details": f.details} for f in profile.factors],
            "effective_privileges": profile.effective_privileges,
            "ai_narrative": profile.ai_narrative,
            "recommendations": profile.recommendations,
        }

    # ─── Incidents ───

    def get_all_incidents(self, severity: Optional[str] = None, incident_type: Optional[str] = None) -> List[Dict]:
        self.initialize()
        filtered = self.incidents
        if severity:
            filtered = [i for i in filtered if i.severity.value == severity]
        if incident_type:
            filtered = [i for i in filtered if i.incident_type.value == incident_type]

        return [self._incident_to_dict(i) for i in sorted(filtered, key=lambda x: x.created_at, reverse=True)]

    def get_incident(self, incident_id: str) -> Optional[Dict]:
        self.initialize()
        incident = next((i for i in self.incidents if i.incident_id == incident_id), None)
        if not incident:
            return None
        return self._incident_to_dict(incident)

    def _incident_to_dict(self, i: Incident) -> Dict:
        return {
            "incident_id": i.incident_id,
            "title": i.title,
            "incident_type": i.incident_type.value,
            "severity": i.severity.value,
            "affected_identities": i.affected_identities,
            "affected_platforms": i.affected_platforms,
            "description": i.description,
            "evidence": i.evidence,
            "recommendations": i.recommendations,
            "created_at": str(i.created_at),
            "status": i.status,
            "ai_explanation": i.ai_explanation,
        }

    def get_incident_summary(self) -> Dict:
        self.initialize()
        by_type = {}
        by_severity = {}
        for i in self.incidents:
            by_type[i.incident_type.value] = by_type.get(i.incident_type.value, 0) + 1
            by_severity[i.severity.value] = by_severity.get(i.severity.value, 0) + 1
        return {
            "total": len(self.incidents),
            "by_type": by_type,
            "by_severity": by_severity,
        }

    # ─── Correlation ───

    def get_correlation_summary(self) -> Dict:
        self.initialize()
        return self.correlation_engine.get_cross_platform_summary()


# Singleton service instance
_service = None

def get_identity_service() -> IdentityService:
    global _service
    if _service is None:
        _service = IdentityService()
    return _service

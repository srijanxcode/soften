"""
Incident Detection Engine — groups related events into security incidents.
"""
import uuid
from datetime import datetime
from typing import List, Dict, Any
from app.models.identity import UnifiedIdentity, AccountStatus, AccountType
from app.models.risk import (
    Incident, IncidentType, IncidentSeverity, RiskProfile, RiskLevel
)
from app.config import settings


class IncidentDetectionEngine:
    """Detects and groups security incidents from risk profiles."""

    def __init__(self, identities: List[UnifiedIdentity],
                 risk_profiles: Dict[str, RiskProfile],
                 anomaly_results: Dict[str, Dict[str, Any]]):
        self.identities = identities
        self.identity_map = {i.identity_id: i for i in identities}
        self.risk_profiles = risk_profiles
        self.anomaly_results = anomaly_results
        self.incidents: List[Incident] = []

    def detect_all(self) -> List[Incident]:
        """Run all incident detection rules."""
        self._detect_privilege_escalation()
        self._detect_dormant_admins()
        self._detect_offboarding_failures()
        self._detect_cross_platform_abuse()
        self._detect_behavioral_anomalies()
        self._detect_token_misuse()
        self._detect_hidden_privilege_paths()
        return self.incidents

    def _detect_privilege_escalation(self):
        for uid, profile in self.risk_profiles.items():
            identity = self.identity_map.get(uid)
            if not identity:
                continue
            if identity.admin_count >= 3:
                self.incidents.append(Incident(
                    incident_id=f"inc-{uuid.uuid4().hex[:8]}",
                    title=f"Cross-Platform Privilege Escalation: {identity.display_name}",
                    incident_type=IncidentType.PRIVILEGE_ESCALATION,
                    severity=IncidentSeverity.CRITICAL,
                    affected_identities=[uid],
                    affected_platforms=[a.platform.value for a in identity.accounts if a.is_admin],
                    description=f"{identity.display_name} has admin privileges on {identity.admin_count} platforms.",
                    evidence=[{"admin_platforms": [a.platform.value for a in identity.accounts if a.is_admin],
                               "risk_score": profile.overall_score}],
                    recommendations=["Review admin necessity", "Implement just-in-time access", "Enable MFA on all platforms"],
                    created_at=datetime.utcnow(), status="open"
                ))

    def _detect_dormant_admins(self):
        for identity in self.identities:
            if not identity.is_high_privilege:
                continue
            for acct in identity.accounts:
                if acct.is_admin and acct.last_login:
                    days = (datetime.utcnow() - acct.last_login).days
                    if days > settings.DORMANCY_THRESHOLD:
                        self.incidents.append(Incident(
                            incident_id=f"inc-{uuid.uuid4().hex[:8]}",
                            title=f"Dormant Admin Account: {identity.display_name} on {acct.platform.value}",
                            incident_type=IncidentType.DORMANT_ADMIN,
                            severity=IncidentSeverity.HIGH,
                            affected_identities=[identity.identity_id],
                            affected_platforms=[acct.platform.value],
                            description=f"Admin account inactive for {days} days on {acct.platform.value}.",
                            evidence=[{"platform": acct.platform.value, "dormant_days": days, "last_login": str(acct.last_login)}],
                            recommendations=["Disable or remove admin privileges", "Verify account necessity"],
                            created_at=datetime.utcnow(), status="open"
                        ))

    def _detect_offboarding_failures(self):
        for identity in self.identities:
            deprovisioned = [a for a in identity.accounts if a.status == AccountStatus.DEPROVISIONED]
            active = [a for a in identity.accounts if a.status == AccountStatus.ACTIVE]
            if deprovisioned and active:
                self.incidents.append(Incident(
                    incident_id=f"inc-{uuid.uuid4().hex[:8]}",
                    title=f"Offboarding Failure: {identity.display_name}",
                    incident_type=IncidentType.OFFBOARDING_FAILURE,
                    severity=IncidentSeverity.CRITICAL,
                    affected_identities=[identity.identity_id],
                    affected_platforms=[a.platform.value for a in active],
                    description=f"Account deprovisioned on {[a.platform.value for a in deprovisioned]} but still active on {[a.platform.value for a in active]}.",
                    evidence=[{"deprovisioned": [a.platform.value for a in deprovisioned],
                               "still_active": [a.platform.value for a in active]}],
                    recommendations=["Immediately disable remaining accounts", "Audit recent activity", "Review offboarding process"],
                    created_at=datetime.utcnow(), status="open"
                ))

    def _detect_cross_platform_abuse(self):
        for uid, profile in self.risk_profiles.items():
            identity = self.identity_map.get(uid)
            if not identity or identity.platform_count < 4:
                continue
            cross_factor = next((f for f in profile.factors if f.category.value == "cross_platform_risk"), None)
            if cross_factor and cross_factor.score >= 60:
                self.incidents.append(Incident(
                    incident_id=f"inc-{uuid.uuid4().hex[:8]}",
                    title=f"Cross-Platform Risk: {identity.display_name}",
                    incident_type=IncidentType.CROSS_PLATFORM_ABUSE,
                    severity=IncidentSeverity.HIGH,
                    affected_identities=[uid],
                    affected_platforms=[a.platform.value for a in identity.accounts],
                    description=f"Identity sprawled across {identity.platform_count} platforms with elevated privileges.",
                    recommendations=["Consolidate access", "Review platform necessity"],
                    created_at=datetime.utcnow(), status="open"
                ))

    def _detect_behavioral_anomalies(self):
        for uid, result in self.anomaly_results.items():
            if result.get("is_anomalous"):
                identity = self.identity_map.get(uid)
                if not identity:
                    continue
                self.incidents.append(Incident(
                    incident_id=f"inc-{uuid.uuid4().hex[:8]}",
                    title=f"Behavioral Anomaly: {identity.display_name}",
                    incident_type=IncidentType.BEHAVIORAL_ANOMALY,
                    severity=IncidentSeverity.MEDIUM,
                    affected_identities=[uid],
                    affected_platforms=[a.platform.value for a in identity.accounts],
                    description=f"ML model detected anomalous behavior (score: {result['anomaly_score']}).",
                    evidence=[result.get("features", {})],
                    recommendations=["Investigate recent activity", "Verify user identity"],
                    created_at=datetime.utcnow(), status="open"
                ))

    def _detect_token_misuse(self):
        for uid, profile in self.risk_profiles.items():
            token_factor = next((f for f in profile.factors if f.category.value == "token_risk"), None)
            if token_factor and token_factor.score >= 50:
                identity = self.identity_map.get(uid)
                if not identity:
                    continue
                self.incidents.append(Incident(
                    incident_id=f"inc-{uuid.uuid4().hex[:8]}",
                    title=f"Token Risk: {identity.display_name}",
                    incident_type=IncidentType.TOKEN_MISUSE,
                    severity=IncidentSeverity.MEDIUM,
                    affected_identities=[uid],
                    description=token_factor.description,
                    recommendations=["Rotate tokens immediately", "Review token scopes"],
                    created_at=datetime.utcnow(), status="open"
                ))

    def _detect_hidden_privilege_paths(self):
        for identity in self.identities:
            for acct in identity.accounts:
                # Check if user is in a group that has nested admin inheritance
                if "IT-Operations" in acct.groups and not acct.is_admin:
                    self.incidents.append(Incident(
                        incident_id=f"inc-{uuid.uuid4().hex[:8]}",
                        title=f"Hidden Privilege Path: {identity.display_name}",
                        incident_type=IncidentType.HIDDEN_PRIVILEGE_PATH,
                        severity=IncidentSeverity.HIGH,
                        affected_identities=[identity.identity_id],
                        affected_platforms=[acct.platform.value],
                        description=f"Nested group membership grants hidden admin via IT-Operations → Nested Hidden Admin.",
                        recommendations=["Audit group hierarchy", "Remove unnecessary nesting"],
                        created_at=datetime.utcnow(), status="open"
                    ))

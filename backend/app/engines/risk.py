"""
Risk Scoring Engine — multi-factor risk computation.
"""
from datetime import datetime, timedelta
from typing import List, Dict, Any
from app.models.identity import UnifiedIdentity, APIToken, AccessEvent
from app.models.risk import RiskFactor, RiskCategory, RiskProfile, RiskLevel
from app.config import settings


class RiskScoringEngine:
    """Computes multi-factor risk scores for each identity."""

    def __init__(self, identities: List[UnifiedIdentity],
                 tokens: List[APIToken], events: List[AccessEvent],
                 effective_privileges: Dict[str, List[str]]):
        self.identities = identities
        self.tokens_by_id = self._group_by_identity(tokens)
        self.events_by_id = self._group_events(events)
        self.effective_privileges = effective_privileges
        self.profiles: Dict[str, RiskProfile] = {}

    def _group_by_identity(self, tokens: List[APIToken]) -> Dict[str, List[APIToken]]:
        d = {}
        for t in tokens:
            d.setdefault(t.identity_id, []).append(t)
        return d

    def _group_events(self, events: List[AccessEvent]) -> Dict[str, List[AccessEvent]]:
        d = {}
        for e in events:
            d.setdefault(e.identity_id, []).append(e)
        return d

    def compute_all(self) -> Dict[str, RiskProfile]:
        """Compute risk profiles for all identities."""
        for identity in self.identities:
            self.profiles[identity.identity_id] = self._compute_profile(identity)
        return self.profiles

    def _compute_profile(self, identity: UnifiedIdentity) -> RiskProfile:
        factors = []
        factors.append(self._privilege_risk(identity))
        factors.append(self._platform_risk(identity))
        factors.append(self._dormancy_risk(identity))
        factors.append(self._token_risk(identity))
        factors.append(self._behavioral_risk(identity))
        factors.append(self._cross_platform_risk(identity))
        factors.append(self._creep_risk(identity))

        # Weighted average
        total_weight = sum(f.weight for f in factors)
        overall = sum(f.score * f.weight for f in factors) / total_weight if total_weight > 0 else 0
        overall = min(100, max(0, overall))

        if overall >= settings.RISK_CRITICAL:
            level = RiskLevel.CRITICAL
        elif overall >= settings.RISK_HIGH:
            level = RiskLevel.HIGH
        elif overall >= settings.RISK_MEDIUM:
            level = RiskLevel.MEDIUM
        else:
            level = RiskLevel.LOW

        privs = self.effective_privileges.get(identity.identity_id, [])

        return RiskProfile(
            identity_id=identity.identity_id,
            display_name=identity.display_name,
            overall_score=round(overall, 1),
            risk_level=level,
            factors=factors,
            effective_privileges=privs,
            last_assessed=datetime.utcnow(),
        )

    def _privilege_risk(self, identity: UnifiedIdentity) -> RiskFactor:
        admin_count = identity.admin_count
        total_roles = identity.total_roles
        score = min(100, admin_count * 25 + total_roles * 5)
        return RiskFactor(
            category=RiskCategory.PRIVILEGE_RISK, score=score, weight=2.0,
            description=f"{admin_count} admin roles across {identity.platform_count} platforms, {total_roles} total roles",
            details={"admin_count": admin_count, "total_roles": total_roles}
        )

    def _platform_risk(self, identity: UnifiedIdentity) -> RiskFactor:
        count = identity.platform_count
        score = min(100, count * 20)
        return RiskFactor(
            category=RiskCategory.PLATFORM_RISK, score=score, weight=1.5,
            description=f"Identity present on {count} platforms",
            details={"platform_count": count}
        )

    def _dormancy_risk(self, identity: UnifiedIdentity) -> RiskFactor:
        max_dormant = 0
        for acct in identity.accounts:
            if acct.last_login:
                days = (datetime.utcnow() - acct.last_login).days
                max_dormant = max(max_dormant, days)
            else:
                max_dormant = max(max_dormant, 365)

        score = 0
        if max_dormant > settings.DORMANCY_THRESHOLD:
            score = min(100, (max_dormant - settings.DORMANCY_THRESHOLD) * 1.5)
            if identity.is_high_privilege:
                score = min(100, score * 1.5)

        return RiskFactor(
            category=RiskCategory.DORMANCY_RISK, score=score, weight=1.2,
            description=f"Longest inactive period: {max_dormant} days" + (" (HIGH PRIVILEGE)" if identity.is_high_privilege and max_dormant > settings.DORMANCY_THRESHOLD else ""),
            details={"max_dormant_days": max_dormant}
        )

    def _token_risk(self, identity: UnifiedIdentity) -> RiskFactor:
        tokens = self.tokens_by_id.get(identity.identity_id, [])
        if not tokens:
            return RiskFactor(category=RiskCategory.TOKEN_RISK, score=0, weight=1.0,
                              description="No API tokens", details={})

        max_age = 0
        unrotated = 0
        for t in tokens:
            age = (datetime.utcnow() - t.created_at).days
            max_age = max(max_age, age)
            if t.last_rotated:
                since_rotation = (datetime.utcnow() - t.last_rotated).days
            else:
                since_rotation = age
            if since_rotation > settings.TOKEN_ROTATION_POLICY:
                unrotated += 1

        score = min(100, (max_age / 365) * 30 + unrotated * 20)
        return RiskFactor(
            category=RiskCategory.TOKEN_RISK, score=score, weight=1.3,
            description=f"{len(tokens)} tokens, oldest {max_age} days, {unrotated} overdue for rotation",
            details={"token_count": len(tokens), "max_age_days": max_age, "unrotated": unrotated}
        )

    def _behavioral_risk(self, identity: UnifiedIdentity) -> RiskFactor:
        events = self.events_by_id.get(identity.identity_id, [])
        if not events:
            return RiskFactor(category=RiskCategory.BEHAVIORAL_RISK, score=0, weight=1.0,
                              description="No access events", details={})

        suspicious = sum(1 for e in events if e.risk_indicators)
        unique_ips = len(set(e.ip_address for e in events))
        unique_locs = len(set(e.location for e in events))
        failed = sum(1 for e in events if not e.is_successful)

        score = min(100, suspicious * 15 + (unique_ips > 10) * 20 + (unique_locs > 5) * 15 + failed * 5)
        return RiskFactor(
            category=RiskCategory.BEHAVIORAL_RISK, score=score, weight=1.4,
            description=f"{suspicious} suspicious events, {unique_ips} unique IPs, {failed} failed attempts",
            details={"suspicious_events": suspicious, "unique_ips": unique_ips, "unique_locations": unique_locs, "failed_attempts": failed}
        )

    def _cross_platform_risk(self, identity: UnifiedIdentity) -> RiskFactor:
        admin_platforms = [a.platform.value for a in identity.accounts if a.is_admin]
        if len(admin_platforms) >= 3:
            score = 90
            desc = f"Admin on {len(admin_platforms)} platforms: {', '.join(admin_platforms)}"
        elif len(admin_platforms) >= 2:
            score = 60
            desc = f"Admin on {len(admin_platforms)} platforms: {', '.join(admin_platforms)}"
        elif len(admin_platforms) == 1:
            score = 20
            desc = f"Admin on 1 platform: {admin_platforms[0]}"
        else:
            score = 0
            desc = "No admin privileges"

        return RiskFactor(
            category=RiskCategory.CROSS_PLATFORM_RISK, score=score, weight=1.8,
            description=desc, details={"admin_platforms": admin_platforms}
        )

    def _creep_risk(self, identity: UnifiedIdentity) -> RiskFactor:
        # Simulate privilege creep by analyzing account age vs permission count
        total_perms = identity.total_permissions + identity.total_roles
        oldest_days = 0
        for acct in identity.accounts:
            age = (datetime.utcnow() - acct.created_at).days
            oldest_days = max(oldest_days, age)

        # More permissions relative to account age = more creep
        if oldest_days > 0:
            creep_rate = total_perms / (oldest_days / 365)
        else:
            creep_rate = total_perms

        score = min(100, creep_rate * 5) if creep_rate > 5 else 0
        return RiskFactor(
            category=RiskCategory.CREEP_RISK, score=score, weight=1.1,
            description=f"{total_perms} permissions accumulated over {oldest_days} days",
            details={"total_permissions": total_perms, "account_age_days": oldest_days, "creep_rate": round(creep_rate, 2)}
        )

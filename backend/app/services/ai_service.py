"""
AI Explanation Service — generates human-readable risk narratives.
Uses template-based generation (works without OpenAI API key).
"""
from typing import Dict, Any, List
from app.models.identity import UnifiedIdentity
from app.models.risk import RiskProfile, RiskLevel, Incident


class AIExplanationService:
    """Generates AI-powered risk explanations and remediation recommendations."""

    def generate_risk_narrative(self, identity: UnifiedIdentity, profile: RiskProfile) -> str:
        """Generate a detailed risk narrative for an identity."""
        parts = []

        # Identity overview
        parts.append(f"**Identity Analysis: {identity.display_name}**\n")
        parts.append(f"This identity ({identity.account_type.value}) is present on "
                     f"{identity.platform_count} platform(s) with {identity.total_roles} roles "
                     f"and {identity.total_permissions} explicit permissions.\n")

        # Privilege analysis
        admin_platforms = [a.platform.value for a in identity.accounts if a.is_admin]
        if admin_platforms:
            parts.append(f"⚠️ **Administrative Privileges Detected**: This identity possesses admin-level "
                         f"access on {', '.join(admin_platforms)}. ")
            if len(admin_platforms) >= 3:
                parts.append("This cross-platform administrative access creates a high-risk lateral "
                             "movement path. A single compromise could grant an attacker control across "
                             "the entire enterprise infrastructure.\n")
            elif len(admin_platforms) >= 2:
                parts.append("Multiple admin roles increase the blast radius of a potential compromise.\n")
            else:
                parts.append("\n")

        # Dormancy analysis
        for factor in profile.factors:
            if factor.category.value == "dormancy_risk" and factor.score > 30:
                dormant_days = factor.details.get("max_dormant_days", 0)
                parts.append(f"🔴 **Dormancy Alert**: The account has been inactive for {dormant_days} days. "
                             f"Inactive accounts with elevated privileges are prime targets for attackers "
                             f"as suspicious activity may go unnoticed.\n")

            if factor.category.value == "token_risk" and factor.score > 30:
                token_count = factor.details.get("token_count", 0)
                max_age = factor.details.get("max_age_days", 0)
                unrotated = factor.details.get("unrotated", 0)
                parts.append(f"🔑 **Token Risk**: {token_count} API token(s) detected, oldest is {max_age} days old. "
                             f"{unrotated} token(s) have exceeded the rotation policy. Unrotated tokens are a "
                             f"significant credential theft vector.\n")

            if factor.category.value == "behavioral_risk" and factor.score > 30:
                suspicious = factor.details.get("suspicious_events", 0)
                parts.append(f"📊 **Behavioral Anomaly**: {suspicious} suspicious access events detected including "
                             f"access from unusual locations or during off-hours. This pattern may indicate "
                             f"credential compromise or unauthorized access.\n")

            if factor.category.value == "privilege_creep" and factor.score > 30:
                total_perms = factor.details.get("total_permissions", 0)
                age = factor.details.get("account_age_days", 0)
                parts.append(f"📈 **Privilege Creep**: {total_perms} permissions accumulated over {age} days "
                             f"indicates progressive privilege accumulation without regular access reviews.\n")

        # Risk summary
        parts.append(f"\n**Overall Risk Score: {profile.overall_score}/100 ({profile.risk_level.value.upper()})**\n")

        if profile.risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH):
            parts.append("🚨 This identity should be reviewed immediately. Recommended actions include "
                         "conducting an access review, implementing just-in-time privileged access, "
                         "enabling MFA on all platforms, and rotating all API tokens.")

        return "\n".join(parts)

    def generate_incident_explanation(self, incident: Incident) -> str:
        """Generate AI explanation for a security incident."""
        templates = {
            "privilege_escalation": (
                f"A cross-platform privilege escalation has been detected. "
                f"The affected identity holds administrative privileges across multiple platforms "
                f"({', '.join(incident.affected_platforms)}). This configuration allows lateral movement "
                f"between systems and significantly increases the blast radius of a potential compromise. "
                f"Immediate review of admin necessity is recommended."
            ),
            "dormant_admin": (
                f"A privileged account has been detected with prolonged inactivity. "
                f"Dormant admin accounts are high-value targets for attackers because suspicious "
                f"activity may not be immediately noticed. Consider disabling the account or "
                f"reducing privileges to least-privilege."
            ),
            "offboarding_failure": (
                f"An incomplete offboarding has been detected. While the identity has been "
                f"deprovisioned on some platforms, active accounts remain on "
                f"{', '.join(incident.affected_platforms)}. This creates unauthorized access risk "
                f"and potential data exfiltration paths. Immediate remediation required."
            ),
            "token_misuse": (
                f"API tokens associated with this identity have exceeded the rotation policy. "
                f"Stale tokens are a significant credential theft vector, especially if associated "
                f"with third-party integrations. Immediate rotation is recommended."
            ),
            "cross_platform_abuse": (
                f"This identity is spread across {len(incident.affected_platforms)} platforms with "
                f"elevated privileges. The identity sprawl creates complex access patterns that are "
                f"difficult to monitor and increase the risk of undetected lateral movement."
            ),
            "behavioral_anomaly": (
                f"Machine learning analysis has flagged this identity's behavior as anomalous. "
                f"The detected patterns deviate significantly from baseline behavior and may indicate "
                f"credential theft, lateral movement, or privilege abuse. Investigation recommended."
            ),
            "hidden_privilege_path": (
                f"A hidden privilege escalation path has been discovered through nested group "
                f"memberships. The identity appears to have standard access, but inherited permissions "
                f"through group hierarchy grant administrative privileges. This is a common attack "
                f"vector for privilege escalation."
            ),
        }
        return templates.get(incident.incident_type.value, incident.description)

    def generate_recommendations(self, identity: UnifiedIdentity, profile: RiskProfile) -> List[str]:
        """Generate specific remediation recommendations."""
        recs = []

        if identity.admin_count >= 2:
            recs.append("Implement Privileged Access Management (PAM) with just-in-time admin elevation")
            recs.append("Separate admin accounts from daily-use accounts")

        for acct in identity.accounts:
            if not acct.mfa_enabled:
                recs.append(f"Enable MFA on {acct.platform.value} account immediately")

        for factor in profile.factors:
            if factor.category.value == "dormancy_risk" and factor.score > 50:
                recs.append("Disable or reduce privileges on dormant accounts")
            if factor.category.value == "token_risk" and factor.score > 30:
                recs.append("Rotate all API tokens and enforce 90-day rotation policy")
            if factor.category.value == "privilege_creep" and factor.score > 30:
                recs.append("Conduct quarterly access review to identify unnecessary permissions")

        if identity.platform_count >= 4:
            recs.append("Consolidate identity footprint — review platform access necessity")

        if identity.account_type.value == "contractor":
            recs.append("Ensure contractor access has an expiration date")

        if not recs:
            recs.append("No immediate action required — continue regular monitoring")

        return recs

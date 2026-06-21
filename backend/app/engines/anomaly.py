"""
Anomaly Detection Engine — Isolation Forest for behavioral anomaly detection.
"""
import numpy as np
from sklearn.ensemble import IsolationForest
from typing import List, Dict, Any
from datetime import datetime
from app.models.identity import UnifiedIdentity, AccessEvent, APIToken
from app.config import settings


class AnomalyDetectionEngine:
    """Uses Isolation Forest to detect anomalous identity behavior."""

    def __init__(self, identities: List[UnifiedIdentity],
                 events: List[AccessEvent], tokens: List[APIToken]):
        self.identities = identities
        self.events_by_id = self._group_events(events)
        self.tokens_by_id = self._group_tokens(tokens)
        self.model = IsolationForest(
            contamination=settings.ANOMALY_CONTAMINATION,
            random_state=42, n_estimators=100
        )
        self.features: Dict[str, np.ndarray] = {}
        self.results: Dict[str, Dict[str, Any]] = {}

    def _group_events(self, events: List[AccessEvent]) -> Dict[str, List[AccessEvent]]:
        d = {}
        for e in events:
            d.setdefault(e.identity_id, []).append(e)
        return d

    def _group_tokens(self, tokens: List[APIToken]) -> Dict[str, List[APIToken]]:
        d = {}
        for t in tokens:
            d.setdefault(t.identity_id, []).append(t)
        return d

    def detect_anomalies(self) -> Dict[str, Dict[str, Any]]:
        """Run anomaly detection on all identities."""
        feature_matrix = []
        identity_ids = []

        for identity in self.identities:
            features = self._extract_features(identity)
            feature_matrix.append(features)
            identity_ids.append(identity.identity_id)
            self.features[identity.identity_id] = features

        if not feature_matrix:
            return {}

        X = np.array(feature_matrix)
        predictions = self.model.fit_predict(X)
        scores = self.model.decision_function(X)

        for i, identity_id in enumerate(identity_ids):
            is_anomalous = bool(predictions[i] == -1)
            anomaly_score = float(-scores[i])  # Higher = more anomalous
            anomaly_score = max(0, min(100, (anomaly_score + 0.5) * 100))

            self.results[identity_id] = {
                "is_anomalous": is_anomalous,
                "anomaly_score": round(anomaly_score, 2),
                "features": {
                    "privilege_count": float(self.features[identity_id][0]),
                    "admin_roles": float(self.features[identity_id][1]),
                    "platform_count": float(self.features[identity_id][2]),
                    "login_frequency": float(self.features[identity_id][3]),
                    "dormant_days": float(self.features[identity_id][4]),
                    "token_age_max": float(self.features[identity_id][5]),
                    "unique_ips": float(self.features[identity_id][6]),
                    "suspicious_events": float(self.features[identity_id][7]),
                    "failed_logins": float(self.features[identity_id][8]),
                    "off_hours_access": float(self.features[identity_id][9]),
                }
            }

        return self.results

    def _extract_features(self, identity: UnifiedIdentity) -> List[float]:
        """Extract feature vector for an identity."""
        events = self.events_by_id.get(identity.identity_id, [])
        tokens = self.tokens_by_id.get(identity.identity_id, [])

        # Feature 1: Total privilege count
        privilege_count = identity.total_roles + identity.total_permissions

        # Feature 2: Admin role count
        admin_roles = identity.admin_count

        # Feature 3: Platform count
        platform_count = identity.platform_count

        # Feature 4: Login frequency (events per day over last 30 days)
        recent_events = [e for e in events if (datetime.utcnow() - e.timestamp).days <= 30]
        login_frequency = len(recent_events) / 30.0

        # Feature 5: Max dormant days
        max_dormant = 0
        for acct in identity.accounts:
            if acct.last_login:
                days = (datetime.utcnow() - acct.last_login).days
                max_dormant = max(max_dormant, days)
            else:
                max_dormant = max(max_dormant, 365)

        # Feature 6: Max token age
        max_token_age = 0
        for t in tokens:
            age = (datetime.utcnow() - t.created_at).days
            max_token_age = max(max_token_age, age)

        # Feature 7: Unique IPs
        unique_ips = len(set(e.ip_address for e in events))

        # Feature 8: Suspicious events
        suspicious = sum(1 for e in events if e.risk_indicators)

        # Feature 9: Failed logins
        failed = sum(1 for e in events if not e.is_successful)

        # Feature 10: Off-hours access
        off_hours = sum(1 for e in events if e.timestamp.hour < 6 or e.timestamp.hour > 22)

        return [
            privilege_count, admin_roles, platform_count,
            login_frequency, max_dormant, max_token_age,
            unique_ips, suspicious, failed, off_hours
        ]

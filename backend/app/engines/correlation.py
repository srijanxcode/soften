"""
Identity Correlation Engine — matches identities across platforms.
"""
from typing import List, Dict
from app.models.identity import UnifiedIdentity


class CorrelationEngine:
    """Correlates identities across multiple platforms using email/name matching."""

    def __init__(self, identities: List[UnifiedIdentity]):
        self.identities = identities
        self._email_index: Dict[str, UnifiedIdentity] = {}
        self._name_index: Dict[str, List[UnifiedIdentity]] = {}
        self._build_indices()

    def _build_indices(self):
        for identity in self.identities:
            self._email_index[identity.email.lower()] = identity
            name_key = identity.display_name.lower().strip()
            if name_key not in self._name_index:
                self._name_index[name_key] = []
            self._name_index[name_key].append(identity)

    def find_by_email(self, email: str):
        return self._email_index.get(email.lower())

    def find_by_name(self, name: str):
        return self._name_index.get(name.lower().strip(), [])

    def get_cross_platform_summary(self) -> Dict:
        """Get summary of identity distribution across platforms."""
        single = sum(1 for i in self.identities if i.platform_count == 1)
        multi = sum(1 for i in self.identities if i.platform_count > 1)
        sprawl = sum(1 for i in self.identities if i.platform_count >= 4)
        return {
            "total_identities": len(self.identities),
            "single_platform": single,
            "multi_platform": multi,
            "high_sprawl": sprawl,
            "platform_distribution": self._platform_counts(),
        }

    def _platform_counts(self) -> Dict[str, int]:
        counts = {}
        for identity in self.identities:
            for acct in identity.accounts:
                p = acct.platform.value
                counts[p] = counts.get(p, 0) + 1
        return counts

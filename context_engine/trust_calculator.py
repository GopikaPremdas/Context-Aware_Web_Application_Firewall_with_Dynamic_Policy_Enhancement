"""
Trust Calculator — Context Plane
Computes dynamic trust score S_t = 0.6 * identity + 0.4 * behavior
"""

import logging
import time
from fastapi import Request
from .identity_profiler import IdentityProfiler
from .behavioral_store import BehavioralStore

logger = logging.getLogger(__name__)


class TrustCalculator:
    def __init__(self, identity_profiler: IdentityProfiler, behavioral_store: BehavioralStore):
        self.identity = identity_profiler
        self.behavior = behavioral_store
        # Weights per paper
        self.W_IDENTITY = 0.6
        self.W_BEHAVIOR = 0.4

    def calculate(self, request: Request) -> tuple[float, dict]:
        """
        Returns (trust_score [0.0–1.0], details_dict)
        score < 0.5  → Strict Path (Deep Inspection)
        score >= 0.5 → Standard Path (Fast)
        """
        client_ip = self._get_client_ip(request)

        # Identity score: JWT validity + role
        identity_score, identity_details = self.identity.score(request)

        # Behavior score: request velocity + IP reputation
        behavior_score, behavior_details = self.behavior.score(client_ip)

        # Weighted sum
        trust_score = (self.W_IDENTITY * identity_score) + (self.W_BEHAVIOR * behavior_score)
        trust_score = max(0.0, min(1.0, trust_score))  # clamp

        details = {
            "trust_score": trust_score,
            "identity_score": identity_score,
            "behavior_score": behavior_score,
            "client_ip": client_ip,
            "identity": identity_details,
            "behavior": behavior_details,
            "path": "strict" if trust_score < 0.5 else "standard",
        }

        logger.debug(f"Trust: IP={client_ip} S_t={trust_score:.3f} (id={identity_score:.2f}, beh={behavior_score:.2f})")
        return trust_score, details

    def _get_client_ip(self, request: Request) -> str:
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
        if request.client:
            return request.client.host
        return "unknown"

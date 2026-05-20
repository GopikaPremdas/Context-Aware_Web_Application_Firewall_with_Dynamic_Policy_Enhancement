"""
Behavioral Store — Context Plane
Tracks request velocity and IP reputation.
Uses in-memory store with optional Redis backend.
"""

import time
import logging
import os
from collections import defaultdict, deque
from threading import Lock

logger = logging.getLogger(__name__)

# Thresholds
RATE_WINDOW_SECONDS = 60
MAX_REQUESTS_STANDARD = 200   # Requests per minute before penalizing
MAX_REQUESTS_STRICT = 50      # Hard throttle

# Known malicious IPs (extend via admin API or feed)
BLOCKLISTED_IPS = set(os.getenv("BLOCKLISTED_IPS", "").split(",")) - {""}


class BehavioralStore:
    """
    In-memory behavioral store.
    For production: swap backend to Redis for multi-process/multi-host support.
    """

    def __init__(self):
        self._request_log: dict[str, deque] = defaultdict(deque)
        self._ip_reputation: dict[str, float] = {}  # 0.0 = bad, 1.0 = good
        self._lock = Lock()
        self._try_redis()

    def _try_redis(self):
        """Attempt Redis connection; fall back to in-memory silently."""
        self._redis = None
        redis_url = os.getenv("REDIS_URL", "")
        if redis_url:
            try:
                import redis
                self._redis = redis.from_url(redis_url, decode_responses=True)
                self._redis.ping()
                logger.info("BehavioralStore: Redis backend connected")
            except Exception as e:
                logger.warning(f"Redis unavailable, using in-memory store: {e}")
                self._redis = None

    def record(self, ip: str):
        """Record a new request from ip."""
        now = time.time()
        with self._lock:
            dq = self._request_log[ip]
            dq.append(now)
            # Purge old entries
            cutoff = now - RATE_WINDOW_SECONDS
            while dq and dq[0] < cutoff:
                dq.popleft()

    def score(self, ip: str) -> tuple[float, dict]:
        """
        Returns (behavior_score [0.0–1.0], details)
        """
        self.record(ip)
        now = time.time()

        # Blocklist check
        if ip in BLOCKLISTED_IPS:
            return 0.0, {"reason": "blocklisted", "ip": ip}

        with self._lock:
            dq = self._request_log[ip]
            cutoff = now - RATE_WINDOW_SECONDS
            recent = sum(1 for t in dq if t >= cutoff)

        # Velocity score: normalize against max threshold
        if recent >= MAX_REQUESTS_STRICT:
            velocity_score = 0.0
        elif recent >= MAX_REQUESTS_STANDARD:
            # Linear decay between standard and strict thresholds
            ratio = (recent - MAX_REQUESTS_STANDARD) / (MAX_REQUESTS_STRICT - MAX_REQUESTS_STANDARD)
            velocity_score = max(0.1, 0.5 * (1.0 - ratio))
        else:
            velocity_score = min(1.0, 1.0 - (recent / MAX_REQUESTS_STANDARD) * 0.3)

        # IP reputation score (default: neutral 0.7)
        reputation = self._ip_reputation.get(ip, 0.7)

        # Blend velocity and reputation
        behavior_score = 0.6 * velocity_score + 0.4 * reputation
        behavior_score = max(0.0, min(1.0, behavior_score))

        return behavior_score, {
            "recent_requests": recent,
            "velocity_score": round(velocity_score, 3),
            "reputation": round(reputation, 3),
            "behavior_score": round(behavior_score, 3),
        }

    def set_reputation(self, ip: str, score: float):
        """Update IP reputation (called by RL agent or admin)."""
        with self._lock:
            self._ip_reputation[ip] = max(0.0, min(1.0, score))

    def get_stats(self) -> dict:
        with self._lock:
            return {
                "tracked_ips": len(self._request_log),
                "blocklisted_ips": len(BLOCKLISTED_IPS),
            }

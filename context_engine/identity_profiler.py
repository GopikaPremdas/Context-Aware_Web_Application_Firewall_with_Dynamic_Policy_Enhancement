"""
Identity Profiler — Context Plane
Validates JWT tokens and computes identity trust score.
"""

import jwt
import logging
import os
from fastapi import Request

logger = logging.getLogger(__name__)

# In production, load from env/secrets manager
JWT_SECRET = os.getenv("JWT_SECRET", "change-me-in-production-use-strong-secret")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")

# Role-based trust weights
ROLE_TRUST = {
    "admin": 1.0,
    "service": 0.9,
    "user": 0.75,
    "guest": 0.4,
    "anonymous": 0.1,
}


class IdentityProfiler:
    def score(self, request: Request) -> tuple[float, dict]:
        """
        Returns (identity_score [0.0–1.0], details)
        """
        auth_header = request.headers.get("Authorization", "")
        api_key = request.headers.get("X-API-Key", "")

        # Try JWT
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
            return self._score_jwt(token)

        # Try API key
        if api_key:
            return self._score_api_key(api_key)

        # No credentials → anonymous
        return ROLE_TRUST["anonymous"], {"method": "none", "role": "anonymous"}

    def _score_jwt(self, token: str) -> tuple[float, dict]:
        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
            role = payload.get("role", "user")
            score = ROLE_TRUST.get(role, 0.5)
            return score, {
                "method": "jwt",
                "role": role,
                "sub": payload.get("sub", "unknown"),
                "valid": True,
            }
        except jwt.ExpiredSignatureError:
            logger.warning("JWT expired")
            return 0.2, {"method": "jwt", "valid": False, "error": "expired"}
        except jwt.InvalidTokenError as e:
            logger.warning(f"JWT invalid: {e}")
            return 0.05, {"method": "jwt", "valid": False, "error": "invalid"}

    def _score_api_key(self, key: str) -> tuple[float, dict]:
        """
        In production: look up key in DB/cache.
        Here we use a simple env-based map.
        """
        valid_keys = {
            os.getenv("ADMIN_API_KEY", "admin-secret-key"): ("admin", 1.0),
            os.getenv("SERVICE_API_KEY", "service-secret-key"): ("service", 0.9),
        }
        if key in valid_keys:
            role, score = valid_keys[key]
            return score, {"method": "api_key", "role": role, "valid": True}
        return 0.15, {"method": "api_key", "valid": False}

"""
Deep Inspector — Data Plane (Layer 3)
Advanced inspection: deserialization, semantic analysis, obfuscation detection.
Only triggered for low-trust sessions (S_t < 0.5).
"""

import re
import base64
import json
import logging
import urllib.parse

logger = logging.getLogger(__name__)


class DeepInspector:
    """
    Performs heavy analysis that would be too expensive for every request.
    Invoked only on Strict Path (trust_score < 0.5).
    """

    def inspect(self, payload: str, headers: dict) -> str | None:
        """
        Returns a reason string if threat detected, else None.
        """
        checks = [
            self._check_encoded_payloads,
            self._check_polyglot,
            self._check_json_injection,
            self._check_header_injection,
            self._check_null_bytes,
            self._check_obfuscation,
            self._check_serialization,
        ]

        for check in checks:
            result = check(payload, headers)
            if result:
                logger.warning(f"DeepInspector hit: {result}")
                return result
        return None

    def _check_encoded_payloads(self, payload: str, headers: dict) -> str | None:
        """Decode and re-inspect: base64, URL double-encoding, HTML entities."""
        # URL double-decode
        try:
            decoded = urllib.parse.unquote(urllib.parse.unquote(payload))
            if decoded != payload:
                if self._has_injection_pattern(decoded):
                    return "double-URL-encoded injection"
        except Exception:
            pass

        # Base64 decode candidates
        b64_candidates = re.findall(r'[A-Za-z0-9+/]{20,}={0,2}', payload)
        for candidate in b64_candidates[:5]:  # Limit to first 5 candidates
            try:
                decoded = base64.b64decode(candidate).decode("utf-8", errors="replace")
                if self._has_injection_pattern(decoded):
                    return f"base64-encoded injection"
            except Exception:
                pass

        # HTML entity decode
        html_decoded = payload.replace("&lt;", "<").replace("&gt;", ">") \
                               .replace("&amp;", "&").replace("&#x27;", "'") \
                               .replace("&#39;", "'").replace("&quot;", '"')
        if html_decoded != payload and self._has_injection_pattern(html_decoded):
            return "HTML-entity-encoded injection"

        return None

    def _check_polyglot(self, payload: str, headers: dict) -> str | None:
        """Detect polyglot payloads that target multiple contexts."""
        polyglot_patterns = [
            r"(?i).*<script.*>.*select.*from.*",
            r"(?i).*javascript:.*union.*select.*",
            r"(?i).*onerror.*exec.*",
            r"(?i).*\{\{.*\}\}.*<script.*",
        ]
        for p in polyglot_patterns:
            if re.search(p, payload):
                return "polyglot injection"
        return None

    def _check_json_injection(self, payload: str, headers: dict) -> str | None:
        """Check for JSON-embedded injections."""
        if not payload.strip().startswith("{"):
            return None
        try:
            obj = json.loads(payload)
            flat = json.dumps(obj)
            if self._has_injection_pattern(flat):
                return "JSON-embedded injection"
        except json.JSONDecodeError:
            # Malformed JSON in a JSON context is suspicious
            content_type = headers.get("content-type", "")
            if "application/json" in content_type:
                return "malformed JSON in JSON context"
        return None

    def _check_header_injection(self, payload: str, headers: dict) -> str | None:
        """Detect CRLF injection in headers."""
        suspicious_headers = ["x-forwarded-for", "user-agent", "referer", "origin", "host"]
        for h in suspicious_headers:
            val = headers.get(h, "")
            if re.search(r"[\r\n]", val):
                return f"CRLF injection in header '{h}'"
            if re.search(r"(?i)(select|union|drop|script|javascript)", val) and len(val) > 100:
                return f"injection in header '{h}'"
        return None

    def _check_null_bytes(self, payload: str, headers: dict) -> str | None:
        """Null byte injection."""
        if "\x00" in payload or "%00" in payload.lower() or "\\x00" in payload.lower():
            return "null byte injection"
        return None

    def _check_obfuscation(self, payload: str, headers: dict) -> str | None:
        """Detect obfuscation techniques."""
        # Hex encoding of keywords
        hex_patterns = [
            r"0x(73656c656374|756e696f6e|64726f70|736372697074)",  # select/union/drop/script hex
        ]
        for p in hex_patterns:
            if re.search(p, payload, re.IGNORECASE):
                return "hex-obfuscated keyword"

        # Excessive whitespace / comment obfuscation in SQL
        if re.search(r"(?i)s\s*e\s*l\s*e\s*c\s*t|u\s*n\s*i\s*o\s*n", payload):
            return "space-obfuscated SQL keyword"

        # SQL comment obfuscation
        if re.search(r"(?i)(sel\/\*.*\*\/ect|un\/\*.*\*\/ion)", payload):
            return "comment-obfuscated SQL"

        return None

    def _check_serialization(self, payload: str, headers: dict) -> str | None:
        """Detect unsafe deserialization patterns."""
        # Java serialized object magic bytes
        if payload.startswith("\xac\xed\x00\x05") or "rO0AB" in payload:
            return "Java serialized object"
        # PHP serialization
        if re.search(r'(?i)O:\d+:"[a-z]+"\:\d+:\{', payload):
            return "PHP serialized object injection"
        # Python pickle
        if payload.startswith("c__builtin__") or "ceval" in payload.lower():
            return "Python pickle injection"
        return None

    def _has_injection_pattern(self, text: str) -> bool:
        """Quick check for common injection patterns."""
        patterns = [
            r"(?i)(select\s+.*\s+from|union\s+select|drop\s+table|insert\s+into)",
            r"(?i)(<script|javascript:|onerror=|onload=)",
            r"(?i)([;&|`]\s*(ls|cat|id|whoami|bash))",
            r"(\.\./){2,}",
        ]
        return any(re.search(p, text) for p in patterns)

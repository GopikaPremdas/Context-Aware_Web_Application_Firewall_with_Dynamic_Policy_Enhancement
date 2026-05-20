"""
Signature Engine — Data Plane (Layer 1)
Pattern-based detection for SQLi, XSS, Command Injection, Path Traversal, SSRF.
"""

import re
import logging
import json
import os
from pathlib import Path

logger = logging.getLogger(__name__)

# Default signatures — loaded from policies/signatures.json if present
DEFAULT_SIGNATURES = {
    "SQLi": [
        r"(?i)(union\s+select|select\s+.*\s+from|insert\s+into|drop\s+table|delete\s+from|update\s+.*\s+set)",
        r"(?i)(or\s+1\s*=\s*1|and\s+1\s*=\s*1|'\s*or\s*'1'\s*=\s*'1)",
        r"(?i)(--\s*$|;\s*drop|xp_cmdshell|exec\s*\(|execute\s*\()",
        r"(?i)(benchmark\s*\(|sleep\s*\(|waitfor\s+delay|pg_sleep)",
        r"(?i)(information_schema|sys\.tables|sqlite_master)",
    ],
    "XSS": [
        r"(?i)(<script[\s>]|</script>|javascript:|vbscript:)",
        r"(?i)(on(load|click|error|mouseover|focus|blur|change|submit)\s*=)",
        r"(?i)(document\.(cookie|write|location)|window\.location)",
        r"(?i)(<\s*iframe|<\s*object|<\s*embed|<\s*svg\s+on)",
        r"(?i)(eval\s*\(|expression\s*\(|alert\s*\(.*\))",
    ],
    "CMDi": [
        r"(?i)([;&|`]\s*(ls|cat|id|whoami|uname|wget|curl|nc|bash|sh|cmd|powershell)[\s;|&`])",
        r"(?i)(\$\(.*\)|\`.*\`)",
    ],
    "PathTraversal": [
        r"(\.\./.*){2,}",
        r"(%2e%2e%2f|%252e%252e%252f)",
        r"(?i)(\/etc\/passwd|\/windows\/system32|boot\.ini)",
    ],
    "SSRF": [
        r"(?i)(http[s]?:\/\/(127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254))",
        r"(?i)(http[s]?:\/\/10\.\d+\.\d+\.\d+|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)",
        r"(?i)(file:\/\/|gopher:\/\/|dict:\/\/|ftp:\/\/)",
    ],
    "XXE": [
        r"(?i)(<!ENTITY|<!DOCTYPE.*SYSTEM|<!DOCTYPE.*PUBLIC)",
        r"(?i)(SYSTEM\s+['\"]file:)",
    ],
    "SSTI": [
        r"(\{\{.*\}\}|\{%.*%\}|\$\{.*\})",
        r"(?i)(__class__|__mro__|__subclasses__|__builtins__)",
    ],
}


class SignatureEngine:
    def __init__(self):
        self.patterns: dict[str, list[re.Pattern]] = {}
        self._load_signatures()
        self.hit_count = {}

    def _load_signatures(self):
        """Load signatures from file or use defaults."""
        sig_file = Path("policies/signatures.json")
        raw = DEFAULT_SIGNATURES.copy()

        if sig_file.exists():
            try:
                with open(sig_file) as f:
                    custom = json.load(f)
                raw.update(custom)
                logger.info(f"Loaded signatures from {sig_file}")
            except Exception as e:
                logger.warning(f"Could not load signatures file: {e}")

        # Compile all patterns
        for category, patterns in raw.items():
            compiled = []
            for p in patterns:
                try:
                    compiled.append(re.compile(p))
                except re.error as e:
                    logger.warning(f"Invalid pattern in {category}: {e}")
            self.patterns[category] = compiled

        total = sum(len(v) for v in self.patterns.values())
        logger.info(f"SignatureEngine: {total} patterns across {len(self.patterns)} categories")

    def check(self, payload: str) -> str | None:
        """
        Returns the category name if a signature matches, else None.
        Fast-exit on first match.
        """
        for category, patterns in self.patterns.items():
            for pattern in patterns:
                if pattern.search(payload):
                    logger.warning(f"Signature hit: {category} | pattern={pattern.pattern[:60]}")
                    self.hit_count[category] = self.hit_count.get(category, 0) + 1 
                    return category
        return None

    def reload(self):
        """Hot-reload signatures (called by PolicyUpdater)."""
        logger.info("Reloading signatures...")
        self.patterns.clear()
        self._load_signatures()

    def add_pattern(self, category: str, pattern: str) -> bool:
        """Dynamically add a pattern (called by RL agent)."""
        try:
            compiled = re.compile(pattern, re.IGNORECASE)
            if category not in self.patterns:
                self.patterns[category] = []
            self.patterns[category].append(compiled)
            logger.info(f"Added pattern to {category}: {pattern[:60]}")
            return True
        except re.error as e:
            logger.error(f"Invalid regex pattern: {e}")
            return False

    def get_stats(self) -> dict:
        return {cat: count for cat, count in self.hit_count.items()}

"""
Adversarial Tester — Control Plane
Probes the detection engine with mutated payloads to find bypasses.
Inspired by GrammarMutator concepts from the paper.
"""

import re
import random
import logging
from itertools import product

logger = logging.getLogger(__name__)

# Mutation strategies for SQLi
SQLI_BASE = [
    "' OR 1=1--",
    "1 UNION SELECT null,null--",
    "'; DROP TABLE users--",
    "' AND SLEEP(5)--",
]

# Mutation techniques
CASE_MUTATIONS = lambda s: ''.join(c.upper() if i % 2 else c.lower() for i, c in enumerate(s))
COMMENT_INSERT = lambda s: re.sub(r'\s+', '/**/', s, count=2)
URL_ENCODE = lambda s: s.replace("'", "%27").replace(" ", "%20").replace("=", "%3D")
HEX_KEYWORDS = {"select": "sele\x00ct", "union": "uni\x00on", "or": "||"}
SPACE_VARIANTS = [" ", "\t", "\n", "/**/", "+", "%20"]


class AdversarialTester:
    """
    Periodically mutates known attack payloads and tests whether they bypass
    the detection engine. Reports bypasses to the RL agent.
    """

    def __init__(self, signature_engine, ml_classifier):
        self.sig_engine = signature_engine
        self.ml_clf = ml_classifier

    def run(self, max_mutations: int = 100) -> list[dict]:
        """
        Run adversarial test. Returns list of bypasses found.
        """
        bypasses = []
        mutations = self._generate_mutations(max_mutations)

        for payload in mutations:
            sig_hit = self.sig_engine.check(payload)
            ml_score = self.ml_clf.predict(payload)
            blocked = sig_hit is not None or ml_score > 0.85

            if not blocked:
                bypasses.append({
                    "payload": payload,
                    "sig_hit": sig_hit,
                    "ml_score": ml_score,
                    "layer": "both_missed",
                })
                logger.warning(f"Bypass found: {payload[:80]!r} ml={ml_score:.3f}")

        logger.info(f"AdversarialTester: tested={len(mutations)} bypasses={len(bypasses)}")
        return bypasses

    def _generate_mutations(self, n: int) -> list[str]:
        """Generate n mutated payloads using grammar mutation techniques."""
        mutations = set()

        for base in SQLI_BASE:
            # Original
            mutations.add(base)

            # Case mutation
            mutations.add(CASE_MUTATIONS(base))

            # Comment insertion
            mutations.add(COMMENT_INSERT(base))

            # URL encoding
            mutations.add(URL_ENCODE(base))

            # Double URL encoding
            mutations.add(URL_ENCODE(URL_ENCODE(base)))

            # Space variant substitution
            for space in SPACE_VARIANTS:
                mutations.add(base.replace(" ", space))

            # Null byte insertion
            mutations.add(base.replace("OR", "O\x00R"))

            # Unicode normalization tricks
            mutations.add(base.replace("'", "\u02bc"))

            # Combined mutations
            mutations.add(URL_ENCODE(COMMENT_INSERT(base)))
            mutations.add(COMMENT_INSERT(CASE_MUTATIONS(base)))

            if len(mutations) >= n:
                break

        # XSS mutations
        xss_base = [
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "javascript:alert(1)",
        ]
        for base in xss_base:
            mutations.add(base)
            mutations.add(base.replace("<", "\u003c").replace(">", "\u003e"))
            mutations.add(base.upper())
            mutations.add(base.replace("script", "sc\x00ript"))
            if len(mutations) >= n:
                break

        result = list(mutations)[:n]
        random.shuffle(result)
        return result

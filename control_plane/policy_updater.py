"""
Policy Updater — Control Plane
Applies RL agent actions by updating WAF-as-Code configuration.
Validates in shadow mode before applying.
"""

import json
import logging
import os
import time
from pathlib import Path
from threading import Lock

logger = logging.getLogger(__name__)

POLICY_FILE = Path("policies/waf_policy.json")
SHADOW_FILE = Path("policies/waf_policy_shadow.json")


class PolicyUpdater:
    def __init__(self):
        self._lock = Lock()
        self._current_policy = self._load_policy()
        self._action_handlers = {
            "tighten_sqli": self._tighten_sqli,
            "tighten_xss": self._tighten_xss,
            "tighten_cmdi": self._tighten_cmdi,
            "lower_ml_threshold": self._lower_ml_threshold,
            "raise_ml_threshold": self._raise_ml_threshold,
            "add_rate_limit": self._add_rate_limit,
            "add_ip_reputation_decay": self._add_reputation_decay,
            "enable_deep_inspection_all": self._enable_deep_inspection_all,
        }

    def _load_policy(self) -> dict:
        default = {
            "version": 1,
            "ml_threshold": 0.85,
            "trust_threshold": 0.5,
            "rate_limit_rpm": 200,
            "deep_inspect_all": False,
            "extra_sqli_patterns": [],
            "extra_xss_patterns": [],
            "extra_cmdi_patterns": [],
            "reputation_decay_factor": 0.95,
            "updated_at": time.time(),
            "rl_updates": 0,
        }
        POLICY_FILE.parent.mkdir(parents=True, exist_ok=True)
        if POLICY_FILE.exists():
            try:
                with open(POLICY_FILE) as f:
                    loaded = json.load(f)
                default.update(loaded)
                logger.info(f"Loaded policy from {POLICY_FILE}")
            except Exception as e:
                logger.warning(f"Could not load policy: {e}, using defaults")
        else:
            self._save_policy(default)
        return default

    def _save_policy(self, policy: dict):
        POLICY_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(POLICY_FILE, "w") as f:
            json.dump(policy, f, indent=2)

    def _validate_shadow(self, policy: dict) -> bool:
        """Basic validation — extend with shadow traffic testing in production."""
        required_keys = {"ml_threshold", "trust_threshold", "rate_limit_rpm"}
        if not required_keys.issubset(policy.keys()):
            return False
        if not (0.5 <= policy["ml_threshold"] <= 1.0):
            return False
        if not (0.1 <= policy["trust_threshold"] <= 0.9):
            return False
        return True

    def apply_action(self, action: str, reward: float, events: list) -> bool:
        """Apply RL agent action with shadow validation."""
        handler = self._action_handlers.get(action)
        if not handler:
            logger.warning(f"Unknown action: {action}")
            return False

        with self._lock:
            candidate = dict(self._current_policy)
            handler(candidate, reward, events)
            candidate["updated_at"] = time.time()
            candidate["rl_updates"] = candidate.get("rl_updates", 0) + 1

            # Shadow validation
            if not self._validate_shadow(candidate):
                logger.warning(f"Policy validation failed for action '{action}' — rejected")
                return False

            # Write shadow file
            with open(SHADOW_FILE, "w") as f:
                json.dump(candidate, f, indent=2)

            # Promote to live
            self._current_policy = candidate
            self._save_policy(candidate)
            logger.info(f"Policy updated via action='{action}' v={candidate['version']+1 if 'version' in candidate else 1}")

        return True

    def get_policy(self) -> dict:
        with self._lock:
            return dict(self._current_policy)

    # ── Action handlers ──────────────────────────────────────────────────────

    def _tighten_sqli(self, policy: dict, reward: float, events: list):
        policy.setdefault("extra_sqli_patterns", [])
        policy["extra_sqli_patterns"].append(r"(?i)(benchmark|extractvalue|updatexml|exp\()")
        logger.info("PolicyUpdater: Added aggressive SQLi patterns")

    def _tighten_xss(self, policy: dict, reward: float, events: list):
        policy.setdefault("extra_xss_patterns", [])
        policy["extra_xss_patterns"].append(r"(?i)(fromcharcode|string\.fromcharcode|atob\(|btoa\()")
        logger.info("PolicyUpdater: Added XSS obfuscation patterns")

    def _tighten_cmdi(self, policy: dict, reward: float, events: list):
        policy.setdefault("extra_cmdi_patterns", [])
        policy["extra_cmdi_patterns"].append(r"(?i)(curl\s+http|wget\s+http|nc\s+-[lnvz])")
        logger.info("PolicyUpdater: Added CMDi network patterns")

    def _lower_ml_threshold(self, policy: dict, reward: float, events: list):
        old = policy["ml_threshold"]
        policy["ml_threshold"] = max(0.6, old - 0.05)
        logger.info(f"PolicyUpdater: ML threshold {old:.2f} → {policy['ml_threshold']:.2f}")

    def _raise_ml_threshold(self, policy: dict, reward: float, events: list):
        old = policy["ml_threshold"]
        policy["ml_threshold"] = min(0.99, old + 0.03)
        logger.info(f"PolicyUpdater: ML threshold {old:.2f} → {policy['ml_threshold']:.2f}")

    def _add_rate_limit(self, policy: dict, reward: float, events: list):
        policy["rate_limit_rpm"] = max(50, policy["rate_limit_rpm"] - 20)
        logger.info(f"PolicyUpdater: Rate limit → {policy['rate_limit_rpm']} rpm")

    def _add_reputation_decay(self, policy: dict, reward: float, events: list):
        policy["reputation_decay_factor"] = max(0.8, policy["reputation_decay_factor"] - 0.02)
        logger.info(f"PolicyUpdater: Reputation decay → {policy['reputation_decay_factor']}")

    def _enable_deep_inspection_all(self, policy: dict, reward: float, events: list):
        policy["deep_inspect_all"] = True
        logger.info("PolicyUpdater: Deep inspection enabled for ALL requests")

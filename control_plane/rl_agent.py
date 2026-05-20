"""
RL Agent — Control Plane
Reinforcement Learning agent that adapts WAF policies.
Implements simplified PPO-inspired reward/action loop.

Reward: R = (α × Detection) - (β × FalsePositives) - (γ × Latency)
"""

import logging
import time
import random
from collections import deque
from threading import Lock, Thread

logger = logging.getLogger(__name__)

# Reward coefficients
ALPHA = 1.0   # Detection reward
BETA  = 0.5   # False positive penalty
GAMMA = 0.1   # Latency penalty


class RLAgent:
    """
    Simplified RL agent that:
    1. Receives events (blocks, bypasses, FP reports)
    2. Computes reward signal
    3. Selects corrective actions
    4. Instructs PolicyUpdater to apply them
    """

    ACTIONS = [
        "tighten_sqli",
        "tighten_xss",
        "tighten_cmdi",
        "lower_ml_threshold",
        "raise_ml_threshold",
        "add_rate_limit",
        "add_ip_reputation_decay",
        "enable_deep_inspection_all",
        "noop",
    ]

    def __init__(self, policy_updater):
        self.policy_updater = policy_updater
        self._event_buffer = deque(maxlen=1000)
        self._lock = Lock()
        self._cumulative_reward = 0.0
        self._update_count = 0
        self._q_table: dict[str, float] = {a: 0.0 for a in self.ACTIONS}
        self._epsilon = 0.2  # Exploration rate
        self._learning_rate = 0.1
        self._gamma_discount = 0.9

        # Start background learning loop
        self._running = True
        self._thread = Thread(target=self._learning_loop, daemon=True)
        self._thread.start()
        logger.info("RLAgent started (background learning loop active)")

    def record_event(self, event_type: str, trust_score: float, details: dict):
        """Record an event for reward computation."""
        with self._lock:
            self._event_buffer.append({
                "type": event_type,        # "block", "bypass", "fp_report"
                "trust_score": trust_score,
                "details": details,
                "timestamp": time.time(),
            })

    def record_bypass(self, payload: str, layer: str):
        """Called when AdversarialTester finds a bypass."""
        self.record_event("bypass", 0.0, {"payload": payload[:100], "layer": layer})

    def record_false_positive(self, request_id: str):
        """Called via admin API when a legitimate request was blocked."""
        self.record_event("fp_report", 1.0, {"request_id": request_id})

    def _compute_reward(self, events: list) -> float:
        """Compute batch reward from recent events."""
        detections = sum(1 for e in events if e["type"] == "block")
        false_positives = sum(1 for e in events if e["type"] == "fp_report")
        bypasses = sum(1 for e in events if e["type"] == "bypass")
        avg_latency = 25.0  # ms — placeholder; wire to real metrics

        # Bypasses are strongly negative
        detection_score = detections - (bypasses * 3)
        fp_penalty = false_positives * BETA
        latency_penalty = (avg_latency / 100.0) * GAMMA

        R = (ALPHA * detection_score) - fp_penalty - latency_penalty
        return R

    def _select_action(self, state: str) -> str:
        """Epsilon-greedy action selection."""
        if random.random() < self._epsilon:
            return random.choice(self.ACTIONS)
        return max(self._q_table, key=self._q_table.get)

    def _update_q(self, action: str, reward: float):
        """Q-table update (simplified)."""
        old = self._q_table[action]
        max_future = max(self._q_table.values())
        self._q_table[action] = old + self._learning_rate * (
            reward + self._gamma_discount * max_future - old
        )

    def _learning_loop(self):
        """Background loop: every 30s, process events and potentially update policy."""
        while self._running:
            time.sleep(30)
            with self._lock:
                events = list(self._event_buffer)
                self._event_buffer.clear()

            if not events:
                continue

            reward = self._compute_reward(events)
            self._cumulative_reward += reward

            bypasses = [e for e in events if e["type"] == "bypass"]
            if bypasses or reward < -2.0:
                # Select corrective action
                action = self._select_action("threat_detected")
                self._update_q(action, reward)
                if action != "noop":
                    self.policy_updater.apply_action(action, reward, events)
                    self._update_count += 1
                    logger.info(f"RLAgent applied action='{action}' reward={reward:.2f} updates={self._update_count}")

            # Decay epsilon over time (less exploration as model matures)
            self._epsilon = max(0.05, self._epsilon * 0.995)

    def get_stats(self) -> dict:
        return {
            "cumulative_reward": round(self._cumulative_reward, 2),
            "update_count": self._update_count,
            "epsilon": round(self._epsilon, 4),
            "q_table": {k: round(v, 3) for k, v in self._q_table.items()},
        }

    def shutdown(self):
        self._running = False

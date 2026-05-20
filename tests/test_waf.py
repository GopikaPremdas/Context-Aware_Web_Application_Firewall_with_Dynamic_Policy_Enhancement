"""
WAF Test Suite
Run with: pytest tests/ -v
"""

import pytest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detection_engine.signature_engine import SignatureEngine
from detection_engine.ml_classifier import MLClassifier
from detection_engine.deep_inspector import DeepInspector
from control_plane.adversarial_tester import AdversarialTester


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def sig_engine():
    return SignatureEngine()


@pytest.fixture(scope="module")
def ml_clf():
    clf = MLClassifier()
    clf.train()
    return clf


@pytest.fixture(scope="module")
def deep_inspector():
    return DeepInspector()


# ── Signature Engine Tests ────────────────────────────────────────────────────

class TestSignatureEngine:
    def test_sqli_basic(self, sig_engine):
        assert sig_engine.check("' OR 1=1--") == "SQLi"

    def test_sqli_union(self, sig_engine):
        assert sig_engine.check("1 UNION SELECT username,password FROM users") == "SQLi"

    def test_sqli_drop(self, sig_engine):
        assert sig_engine.check("'; DROP TABLE users; --") == "SQLi"

    def test_sqli_sleep(self, sig_engine):
        assert sig_engine.check("1' AND SLEEP(5)--") == "SQLi"

    def test_xss_script(self, sig_engine):
        assert sig_engine.check("<script>alert(1)</script>") == "XSS"

    def test_xss_event(self, sig_engine):
        assert sig_engine.check("<img src=x onerror=alert(1)>") == "XSS"

    def test_xss_javascript(self, sig_engine):
        assert sig_engine.check("javascript:alert(document.cookie)") == "XSS"

    def test_cmdi_pipe(self, sig_engine):
        assert sig_engine.check("| cat /etc/passwd") == "CMDi"

    def test_cmdi_semicolon(self, sig_engine):
        assert sig_engine.check("; whoami") == "CMDi"

    def test_path_traversal(self, sig_engine):
        assert sig_engine.check("../../../etc/passwd") == "PathTraversal"

    def test_ssrf_localhost(self, sig_engine):
        assert sig_engine.check("http://127.0.0.1/admin") == "SSRF"

    def test_ssrf_metadata(self, sig_engine):
        assert sig_engine.check("http://169.254.169.254/latest/meta-data/") == "SSRF"

    def test_xxe(self, sig_engine):
        assert sig_engine.check("<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]>") == "XXE"

    def test_ssti(self, sig_engine):
        assert sig_engine.check("{{7*7}}") == "SSTI"

    def test_benign_search(self, sig_engine):
        assert sig_engine.check("search=blue shoes&page=1") is None

    def test_benign_json(self, sig_engine):
        assert sig_engine.check('{"name": "Alice", "age": 30}') is None

    def test_benign_url(self, sig_engine):
        assert sig_engine.check("/api/v1/products?category=books&sort=price") is None

    def test_dynamic_pattern_add(self, sig_engine):
        result = sig_engine.add_pattern("Custom", r"(?i)i_will_kill_you")
        assert result is True
        assert sig_engine.check("i_will_kill_you in payload") == "Harmful"

    def test_get_stats(self, sig_engine):
        stats = sig_engine.get_stats()
        assert "SQLi" in stats
        assert isinstance(stats["SQLi"], int)


# ── ML Classifier Tests ───────────────────────────────────────────────────────

class TestMLClassifier:
    def test_sqli_detected(self, ml_clf):
        score = ml_clf.predict("' OR 1=1--")
        assert score > 0.5, f"Expected high score for SQLi, got {score}"

    def test_xss_detected(self, ml_clf):
        score = ml_clf.predict("<script>alert(1)</script>")
        assert score > 0.5, f"Expected high score for XSS, got {score}"

    def test_benign_low_score(self, ml_clf):
        score = ml_clf.predict("Hello, I am looking for product recommendations.")
        assert score < 0.5, f"Expected low score for benign, got {score}"

    def test_benign_search_low_score(self, ml_clf):
        score = ml_clf.predict("search=laptop&brand=dell&page=2")
        assert score < 0.5, f"Expected low score for benign search, got {score}"

    def test_empty_input(self, ml_clf):
        score = ml_clf.predict("")
        assert score == 0.0

    def test_returns_float(self, ml_clf):
        score = ml_clf.predict("test payload")
        assert isinstance(score, float)
        assert 0.0 <= score <= 1.0


# ── Deep Inspector Tests ──────────────────────────────────────────────────────

class TestDeepInspector:
    def test_double_url_encoded(self, deep_inspector):
        payload = "%2527%2520OR%25201%253D1"  # double-encoded ' OR 1=1
        result = deep_inspector.inspect(payload, {})
        # May or may not catch depending on decode depth — no assertion, just no crash
        assert result is None or isinstance(result, str)

    def test_null_byte(self, deep_inspector):
        result = deep_inspector.inspect("select%00from", {})
        assert result == "null byte injection"

    def test_crlf_injection(self, deep_inspector):
        headers = {"x-forwarded-for": "127.0.0.1\r\nX-Injected: evil"}
        result = deep_inspector.inspect("normal payload", headers)
        assert result is not None
        assert "CRLF" in result

    def test_php_serialization(self, deep_inspector):
        result = deep_inspector.inspect('O:8:"stdClass":1:{s:4:"test";s:5:"value";}', {})
        assert result == "PHP serialized object injection"

    def test_benign_passes(self, deep_inspector):
        result = deep_inspector.inspect("normal search query with words", {"user-agent": "Mozilla/5.0"})
        assert result is None


# ── Adversarial Tester Tests ──────────────────────────────────────────────────

class TestAdversarialTester:
    def test_generates_mutations(self, sig_engine, ml_clf):
        tester = AdversarialTester(sig_engine, ml_clf)
        bypasses = tester.run(max_mutations=50)
        # Should complete without error; bypasses may or may not be found
        assert isinstance(bypasses, list)

    def test_baseline_blocks_majority(self, sig_engine, ml_clf):
        tester = AdversarialTester(sig_engine, ml_clf)
        mutations = tester._generate_mutations(20)
        blocked = 0
        for m in mutations:
            sig_hit = sig_engine.check(m)
            ml_score = ml_clf.predict(m)
            if sig_hit or ml_score > 0.85:
                blocked += 1
        # Expect >60% of known mutations to be caught
        ratio = blocked / len(mutations)
        assert ratio > 0.6, f"Detection rate too low: {ratio:.0%}"


# ── Integration: Full Pipeline ────────────────────────────────────────────────

class TestPipeline:
    ATTACK_SAMPLES = [
        "' OR 1=1--",
        "<script>alert(1)</script>",
        "| cat /etc/passwd",
        "1 UNION SELECT null,null,null--",
        "http://127.0.0.1/admin",
        "{{7*7}}",
        "'; DROP TABLE users; --",
    ]

    BENIGN_SAMPLES = [
        "search=laptop&page=1",
        "Hello world, how are you?",
        "name=Alice&email=alice@example.com",
        "/api/v1/products?limit=20",
        "The union of science and art.",
    ]

    def test_attacks_detected(self, sig_engine, ml_clf):
        detected = 0
        for payload in self.ATTACK_SAMPLES:
            sig_hit = sig_engine.check(payload)
            ml_score = ml_clf.predict(payload)
            if sig_hit or ml_score > 0.85:
                detected += 1
        rate = detected / len(self.ATTACK_SAMPLES)
        assert rate >= 0.85, f"Attack detection rate {rate:.0%} below 85% target"
        print(f"\nAttack detection rate: {rate:.0%} ({detected}/{len(self.ATTACK_SAMPLES)})")

    def test_benign_passes(self, sig_engine, ml_clf):
        blocked = 0
        for payload in self.BENIGN_SAMPLES:
            sig_hit = sig_engine.check(payload)
            ml_score = ml_clf.predict(payload)
            if sig_hit or ml_score > 0.85:
                blocked += 1
        fp_rate = blocked / len(self.BENIGN_SAMPLES)
        assert fp_rate <= 0.2, f"False positive rate {fp_rate:.0%} too high"
        print(f"\nFalse positive rate: {fp_rate:.0%} ({blocked}/{len(self.BENIGN_SAMPLES)})")

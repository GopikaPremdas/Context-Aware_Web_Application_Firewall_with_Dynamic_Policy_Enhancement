# Context-Aware WAF
### Zero-Trust + RL-Driven Self-Healing Web Application Firewall

---

## What It Does

This WAF sits in front of your application and inspects every request through three layers:

1. **Signature Engine** — Fast regex-based detection (SQLi, XSS, CMDi, SSRF, XXE, SSTI, Path Traversal)
2. **ML Classifier** — Decision Tree (~93% accuracy) trained on injection patterns
3. **Deep Inspector** — Triggered only for low-trust sessions; catches encoded/obfuscated payloads

Trust scores are computed per-request using **JWT identity (60%)** and **request velocity (40%)**. Requests with `trust_score < 0.5` go through all three layers. High-trust requests skip Layer 3 for lower latency.

An **RL Agent** runs in the background, ingests bypass events from the AdversarialTester, and updates WAF policy automatically (WAF-as-Code).

---

## Quick Start (3 steps)

### Prerequisites
- Python 3.11+  OR  Docker + Docker Compose

---

### Option A — Python (fastest to get running)

```bash
# 1. Clone/enter the project directory
cd waf

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run
python main.py
```

WAF is now running at **http://localhost:8080**

---

### Option B — Docker Compose (recommended for deployment)

```bash
# 1. Copy and edit environment file
cp .env.example .env
# Edit .env — at minimum change the three secret values

# 2. Build and start
docker compose up --build

# To run in background:
docker compose up -d --build
```

WAF + Redis running at **http://localhost:8080**

---

### Option C — Docker only (no Redis)

```bash
docker build -t context-waf .
docker run -p 8080:8080 --env-file .env context-waf
```

---

## Verify It's Working

```bash
# Health check
curl http://localhost:8080/health

# Test a malicious payload (should return 403)
curl -X POST http://localhost:8080/api/test \
  -H "Content-Type: application/json" \
  -d '{"payload": "'\'' OR 1=1--"}'

# Test a benign payload (should return ALLOW)
curl -X POST http://localhost:8080/api/test \
  -H "Content-Type: application/json" \
  -d '{"payload": "search=blue shoes&page=1"}'

# WAF stats
curl http://localhost:8080/api/status
```

---

## Admin API

All admin endpoints require the `WAF_ADMIN_TOKEN` header:

```bash
TOKEN="admin-change-me-in-production"

# Full stats
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/admin/stats

# Run adversarial test (finds bypass holes + triggers RL healing)
curl -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8080/admin/adversarial-test

# Report a false positive (feeds RL agent)
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"request_id": "abc12345", "reason": "legitimate search query"}' \
  http://localhost:8080/admin/false-positive

# View current WAF-as-Code policy
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/admin/policy

# Add a custom signature pattern
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"category": "Custom", "pattern": "(?i)evil_token"}' \
  http://localhost:8080/admin/add-pattern

# Hot-reload signatures from disk
curl -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8080/admin/reload-signatures

# Set IP reputation (0.0 = block, 1.0 = trust)
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ip": "1.2.3.4", "score": 0.0}' \
  http://localhost:8080/admin/set-reputation
```

---

## Using JWT Authentication

Generate a test JWT to get higher trust scores:

```python
import jwt
token = jwt.encode(
    {"sub": "user1", "role": "user", "exp": 9999999999},
    "change-me-in-production-use-strong-secret",
    algorithm="HS256"
)
print(token)
```

Use it in requests:
```bash
curl -H "Authorization: Bearer <token>" http://localhost:8080/your-app-endpoint
```

Role trust values: `admin=1.0`, `service=0.9`, `user=0.75`, `guest=0.4`, `anonymous=0.1`

---

## Running Tests

```bash
# Install pytest if not already installed
pip install pytest

# Run full test suite
pytest tests/ -v

# Run with coverage
pip install pytest-cov
pytest tests/ -v --cov=. --cov-report=term-missing
```

Expected output:
- Attack detection rate ≥ 85%
- False positive rate ≤ 20%
- All unit tests pass

---

## Configuration

### Environment Variables (`.env`)

| Variable | Default | Description |
|---|---|---|
| `JWT_SECRET` | `change-me...` | **Change this!** Used to verify JWTs |
| `WAF_ADMIN_TOKEN` | `admin-change-me...` | **Change this!** Admin API bearer token |
| `ADMIN_API_KEY` | `admin-secret-key` | API key for admin identity |
| `SERVICE_API_KEY` | `service-secret-key` | API key for service identity |
| `REDIS_URL` | *(empty)* | Redis URL; falls back to in-memory if unset |
| `BLOCKLISTED_IPS` | *(empty)* | Comma-separated IPs to always block |
| `JWT_ALGORITHM` | `HS256` | JWT signing algorithm |

### WAF Policy (`policies/waf_policy.json`)

Updated automatically by the RL agent. You can also edit manually and hot-reload:

| Field | Default | Description |
|---|---|---|
| `ml_threshold` | `0.85` | ML score above which to block (RL adjusts) |
| `trust_threshold` | `0.5` | Trust score below which to apply deep inspection |
| `rate_limit_rpm` | `200` | Max requests per IP per minute |
| `deep_inspect_all` | `false` | Force deep inspection for all requests |
| `extra_sqli_patterns` | `[]` | RL-added SQLi regex patterns |

---

## Architecture

```
Request
   │
   ▼
┌─────────────────────────────────────────────┐
│              CONTEXT PLANE                  │
│  IdentityProfiler → TrustCalculator         │
│  BehavioralStore  → S_t [0.0 – 1.0]        │
└──────────────┬──────────────────────────────┘
               │
        S_t >= 0.5?
        ┌──────┴──────┐
     Fast Path    Strict Path
        │              │
        ▼              ▼
┌──────────────────────────────┐
│          DATA PLANE          │
│  Layer 1: SignatureEngine    │  ← Always runs (fast)
│  Layer 2: MLClassifier       │  ← Always runs (fast)
│  Layer 3: DeepInspector      │  ← Strict path only
└──────────────────────────────┘
               │
          BLOCK / ALLOW
               │
┌──────────────▼──────────────────────────────┐
│            CONTROL PLANE                    │
│  AdversarialTester → finds bypasses         │
│  RLAgent → reward signal + action select    │
│  PolicyUpdater → WAF-as-Code hot reload     │
└─────────────────────────────────────────────┘
```

---

## Production Checklist

- [ ] Change `JWT_SECRET` to a strong random value (32+ chars)
- [ ] Change `WAF_ADMIN_TOKEN` to a strong random value
- [ ] Set `REDIS_URL` for multi-process behavioral tracking
- [ ] Put WAF behind HTTPS (nginx/Caddy as TLS terminator)
- [ ] Set `BLOCKLISTED_IPS` for known bad actors
- [ ] Schedule `POST /admin/adversarial-test` via cron (e.g. every 6 hours)
- [ ] Monitor `X-WAF-Trust-Score` and `X-WAF-Latency-Ms` response headers
- [ ] Review `policies/waf_policy.json` after RL updates

---

## Response Headers

The WAF adds these headers to every allowed request:

| Header | Example | Description |
|---|---|---|
| `X-WAF-Trust-Score` | `0.75` | Computed trust score for this session |
| `X-WAF-Latency-Ms` | `12.4` | WAF processing time in milliseconds |
| `X-WAF-Path` | `standard` | `standard` or `strict` inspection path |

---

## Project Structure

```
waf/
├── main.py                    ← Entry point
├── app.py                     ← FastAPI factory + WAF middleware
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── policies/
│   └── waf_policy.json        ← WAF-as-Code (auto-updated by RL)
├── context_engine/
│   ├── trust_calculator.py    ← S_t = 0.6×identity + 0.4×behavior
│   ├── identity_profiler.py   ← JWT/API-key validation
│   └── behavioral_store.py    ← Rate tracking + IP reputation
├── detection_engine/
│   ├── signature_engine.py    ← Regex pattern matching
│   ├── ml_classifier.py       ← Decision Tree (~93% accuracy)
│   └── deep_inspector.py      ← Encoding/obfuscation analysis
├── control_plane/
│   ├── rl_agent.py            ← PPO-inspired reward + action loop
│   ├── policy_updater.py      ← WAF-as-Code lifecycle
│   └── adversarial_tester.py  ← GrammarMutator bypass finder
├── api/
│   ├── routes.py              ← /api/* public endpoints
│   └── admin_routes.py        ← /admin/* management endpoints
└── tests/
    └── test_waf.py            ← Full test suite (pytest)
```

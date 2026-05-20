"""
Admin Routes — WAF management API
Protected in production — add auth middleware as needed.
"""

import os
from fastapi import APIRouter, Request, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel

admin_router = APIRouter()
security = HTTPBearer(auto_error=False)

ADMIN_TOKEN = os.getenv("WAF_ADMIN_TOKEN", "admin-change-me-in-production")


def require_admin(credentials: HTTPAuthorizationCredentials = Depends(security)):
    if not credentials or credentials.credentials != ADMIN_TOKEN:
        raise HTTPException(status_code=401, detail="Unauthorized")


class FalsePositiveReport(BaseModel):
    request_id: str
    reason: str = ""


class AddPattern(BaseModel):
    category: str
    pattern: str


class SetReputation(BaseModel):
    ip: str
    score: float


@admin_router.get("/stats")
async def admin_stats(request: Request):
    """Full WAF statistics."""
    return {
        "request_stats": request.app.state.stats,
        "rl_agent": request.app.state.rl_agent.get_stats(),
        "signature_engine": request.app.state.signature_engine.get_stats(),
        "policy": request.app.state.policy_updater.get_policy(),
        "behavioral_store": request.app.state.adversarial_tester.sig_engine.get_stats(),
    }


@admin_router.post("/false-positive", dependencies=[Depends(require_admin)])
async def report_false_positive(report: FalsePositiveReport, request: Request):
    """Report a false positive — feeds negative reward to RL agent."""
    request.app.state.rl_agent.record_false_positive(report.request_id)
    return {"status": "recorded", "request_id": report.request_id}


@admin_router.post("/adversarial-test", dependencies=[Depends(require_admin)])
async def run_adversarial_test(request: Request):
    """Trigger an adversarial test run and apply RL corrections."""
    tester = request.app.state.adversarial_tester
    rl_agent = request.app.state.rl_agent

    bypasses = tester.run(max_mutations=200)
    for bypass in bypasses:
        rl_agent.record_bypass(bypass["payload"], bypass["layer"])

    return {
        "bypasses_found": len(bypasses),
        "samples": [b["payload"][:80] for b in bypasses[:5]],
        "rl_notified": True,
    }


@admin_router.post("/add-pattern", dependencies=[Depends(require_admin)])
async def add_pattern(body: AddPattern, request: Request):
    """Manually add a signature pattern."""
    success = request.app.state.signature_engine.add_pattern(body.category, body.pattern)
    return {"success": success, "category": body.category, "pattern": body.pattern}


@admin_router.post("/reload-signatures", dependencies=[Depends(require_admin)])
async def reload_signatures(request: Request):
    """Hot-reload signature rules from disk."""
    request.app.state.signature_engine.reload()
    return {"status": "reloaded"}


@admin_router.post("/set-reputation", dependencies=[Depends(require_admin)])
async def set_reputation(body: SetReputation, request: Request):
    """Manually set IP reputation score (0.0=malicious, 1.0=trusted)."""
    # Access behavioral store through trust calculator
    trust_calc = request.app.state.trust_calculator
    trust_calc.behavior.set_reputation(body.ip, body.score)
    return {"ip": body.ip, "score": body.score}


@admin_router.get("/policy", dependencies=[Depends(require_admin)])
async def get_policy(request: Request):
    """Get current WAF-as-Code policy."""
    return request.app.state.policy_updater.get_policy()

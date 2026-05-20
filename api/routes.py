"""
API Routes — Public endpoints and proxy passthrough
"""

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

router = APIRouter()

class testPattern(BaseModel):
    payload: str

@router.get("/status")
async def status(request: Request):
    """WAF status and basic stats."""
    stats = request.app.state.stats
    policy = request.app.state.policy_updater.get_policy()
    return {
        "status": "active",
        "stats": stats,
        "policy_version": policy.get("rl_updates", 0),
        "ml_threshold": policy.get("ml_threshold", 0.85),
    }


@router.post("/test")
async def test_payload(body:testPattern,request: Request):
    """
    Test endpoint — submit a payload and see how WAF evaluates it.
    Useful for development and validation.
    """
    body = await request.json()
    payload = body.get("payload", "")

    sig_hit = request.app.state.signature_engine.check(payload)
    ml_score = request.app.state.ml_classifier.predict(payload)
    trust_score, trust_details = request.app.state.trust_calculator.calculate(request)
    deep_result = None

    if trust_score < 0.5:
        deep_result = request.app.state.deep_inspector.inspect(payload, dict(request.headers))

    blocked = sig_hit is not None or ml_score > 0.85 or deep_result is not None

    return {
        "payload": payload[:200],
        "verdict": "BLOCK" if blocked else "ALLOW",
        "layers": {
            "signature": {"hit": sig_hit, "blocked": sig_hit is not None},
            "ml_classifier": {"score": round(ml_score, 4), "blocked": ml_score > 0.85},
            "deep_inspector": {"result": deep_result, "triggered": trust_score < 0.5, "blocked": deep_result is not None},
        },
        "trust": {
            "score": round(trust_score, 3),
            "path": trust_details["path"],
        },
    }

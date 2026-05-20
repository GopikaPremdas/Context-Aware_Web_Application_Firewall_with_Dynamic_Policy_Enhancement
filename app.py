"""
WAF Application Factory
"""

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
import logging
import time
import json
from context_engine.trust_calculator import TrustCalculator
from context_engine.identity_profiler import IdentityProfiler
from context_engine.behavioral_store import BehavioralStore
from detection_engine.signature_engine import SignatureEngine
from detection_engine.ml_classifier import MLClassifier
from detection_engine.deep_inspector import DeepInspector
from control_plane.rl_agent import RLAgent
from control_plane.policy_updater import PolicyUpdater
from control_plane.adversarial_tester import AdversarialTester
from api.routes import router
from api.admin_routes import admin_router

logger = logging.getLogger(__name__)


def create_app() -> FastAPI:
    app = FastAPI(
        title="Context-Aware WAF",
        description="Zero-Trust WAF with RL-Driven Self-Healing",
        version="1.0.0"
    )

    # Template engine
    templates = Jinja2Templates(directory="templates")
    app.state.templates = templates

    # CORS (adjust origins for production)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Static files
    app.mount("/static", StaticFiles(directory="static"), name="static")

    # Initialize components
    behavioral_store = BehavioralStore()
    identity_profiler = IdentityProfiler()
    trust_calculator = TrustCalculator(identity_profiler, behavioral_store)
    signature_engine = SignatureEngine()
    ml_classifier = MLClassifier()
    deep_inspector = DeepInspector()
    policy_updater = PolicyUpdater()
    rl_agent = RLAgent(policy_updater)
    adversarial_tester = AdversarialTester(signature_engine, ml_classifier)

    # Store in app state for access in middleware/routes
    app.state.trust_calculator = trust_calculator
    app.state.signature_engine = signature_engine
    app.state.ml_classifier = ml_classifier
    app.state.deep_inspector = deep_inspector
    app.state.rl_agent = rl_agent
    app.state.policy_updater = policy_updater
    app.state.adversarial_tester = adversarial_tester
    app.state.stats = {
        "total_requests": 0,
        "blocked_requests": 0,
        # "fast_path": 0,
        # "strict_path": 0,
        # "rl_updates": 0,
    }

    @app.middleware("http")
    async def waf_middleware(request: Request, call_next):
        start_time = time.time()

        if request.url.path in ['/api/test'] and request.method == "POST":
            app.state.stats["total_requests"] += 1

            try:
                # Read body once
                body_bytes = await request.body()
                body_str = body_bytes.decode("utf-8", errors="replace")

                # ── CONTEXT PLANE ──────────────────────────────────────────
                trust_score, trust_details = trust_calculator.calculate(request)

                # ── DATA PLANE ─────────────────────────────────────────────
                inspection_result = await inspect_request(
                    request, body_str, trust_score,
                    signature_engine, ml_classifier, deep_inspector
                )

                if inspection_result["blocked"]:
                    app.state.stats["blocked_requests"] += 1
                    # Negative reward to RL agent if it was a bypass scenario
                    rl_agent.record_event("block", trust_score, inspection_result)
                    return JSONResponse(
                        status_code=403,
                        content={
                            "error": "Request blocked by WAF",
                            "reason": inspection_result["reason"],
                            "request_id": inspection_result.get("request_id", ""),
                        },
                        headers={"Access-Control-Allow-Origin": "*"}
                    )

                # if trust_score < 0.5:
                #     app.state.stats["strict_path"] += 1
                # else:
                #     app.state.stats["fast_path"] += 1

                # Pass through
                import requests
                res = requests.post("http://127.0.0.1:5000/api/test", json={"payload": body_str})  # Simulate forwarding to backend
                response = await call_next(request)
                latency = (time.time() - start_time) * 1000
                response.headers["X-WAF-Trust-Score"] = f"{trust_score:.2f}"
                response.headers["X-WAF-Latency-Ms"] = f"{latency:.1f}"
                response.headers["X-WAF-Path"] = "strict" if trust_score < 0.5 else "standard"
                response.headers["Access-Control-Allow-Origin"] = "*"
                response.content = res.content
                return response

            except Exception as e:
                logger.error(f"WAF middleware error: {e}", exc_info=True)
                # Fail open (log only) — change to fail-closed by returning 500
                return await call_next(request)
        return await call_next(request)

    # Include routers
    app.include_router(router, prefix="/api")
    app.include_router(admin_router, prefix="/admin")
    @app.get("/")
    async def index(request: Request):
        """Serve the index page."""
        return request.app.state.templates.TemplateResponse("index.html", {"request": request})

    @app.get("/health")
    async def health():
        return {"status": "ok", "version": "1.0.0"}

    @app.on_event("startup")
    async def startup():
        logger.info("WAF engine started")
        # Train ML model on startup with built-in samples
        ml_classifier.train()
        logger.info("ML Classifier trained and ready")

    return app


async def inspect_request(
    request: Request,
    body: str,
    trust_score: float,
    sig_engine: SignatureEngine,
    ml_clf: MLClassifier,
    deep_inspector: DeepInspector,
) -> dict:
    """Multi-layer inspection pipeline."""
    import uuid
    request_id = str(uuid.uuid4())[:8]

    # Collect all input surfaces
    query_string = str(request.url.query)
    path = str(request.url.path)
    headers = dict(request.headers)
    inputs = [query_string, body, path]
    combined = " ".join(inputs)

    # Layer 1: Signature check (always runs — fast)
    sig_hit = sig_engine.check(combined)
    if sig_hit:
        return {"blocked": True, "reason": f"Signature match: {sig_hit}", "request_id": request_id, "layer": "signature"}

    # Layer 2: ML Classifier (always runs — fast)
    ml_score = ml_clf.predict(combined)
    if ml_score > 0.85:
        return {"blocked": True, "reason": f"ML classifier score {ml_score:.2f}", "request_id": request_id, "layer": "ml"}

    # Layer 3: Deep Inspection (only for low-trust sessions)
    bdy = json.loads(body) if body else {}
    if trust_score < 0.5:
        deep_hit = deep_inspector.inspect(bdy.get("payload", ""), headers)
        if deep_hit:
            return {"blocked": True, "reason": f"Deep inspection: {deep_hit}", "request_id": request_id, "layer": "deep"}

    return {"blocked": False, "request_id": request_id, "ml_score": ml_score, "trust_score": trust_score}

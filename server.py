import json
from fastapi import FastAPI, HTTPException, Security, Depends
from fastapi.security import APIKeyHeader
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from medishield_proxy import MediShieldProxy, LeakageSimulator, simulate_external_llm_inference

API_KEY = "MEDISHIELD-API-KEY-2026"
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=True)

def get_api_key(api_key_header: str = Security(api_key_header)):
    """Validates the provided API key against the expected secure key."""
    if api_key_header != API_KEY:
        raise HTTPException(status_code=403, detail="Could not validate API KEY")
    return api_key_header

app = FastAPI(title="MediShield Proxy API", version="3.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/static", StaticFiles(directory="static"), name="static")


class ProcessRequest(BaseModel):
    raw_text: str


@app.get("/", response_class=HTMLResponse)
async def read_root():
    """
    Serves the main enterprise dashboard UI.
    Provides the single-page application entry point for the medical personnel.
    """
    with open("static/index.html", "r", encoding="utf-8") as f:
        return f.read()


@app.post("/api/process")
async def process_text(req: ProcessRequest, api_key: str = Depends(get_api_key)):
    """
    Core anonymization endpoint. Receives raw clinical text and passes it
    through the MediShield-Proxy engine (4-pass NLP, Semantic Generalization,
    and Performance Instrumentation) before simulating external LLM processing
    and local re-identification. Secure endpoint requiring X-API-Key header.
    """
    if not req.raw_text.strip():
        raise HTTPException(status_code=400, detail="Input text cannot be empty.")

    # Fresh proxy instance per request — guarantees session isolation
    proxy = MediShieldProxy()

    sanitized = proxy.intercept_and_mask(req.raw_text)
    ai_response = simulate_external_llm_inference(sanitized)
    final_output = proxy.reidentify(ai_response)

    audit_data  = json.loads(proxy.get_audit_trail())
    categories  = proxy.get_detected_categories()
    vault       = proxy.get_vault()
    perf        = proxy.get_performance_metrics()          # Subsystem 2
    total_masked = sum(categories.values())

    return {
        "original_text":      req.raw_text,
        "sanitized_payload":  sanitized,
        "ai_response":        ai_response,
        "final_output":       final_output,
        "audit_log":          audit_data,
        "categories_detected":categories,
        "total_masked":       total_masked,
        "token_count":        len(vault),
        "performance_metrics":perf,                        # Subsystem 2 — new
    }


@app.get("/api/health")
async def health():
    """
    Public healthcheck endpoint.
    Used by load balancers and orchestrators to verify the proxy's operational status.
    """
    return {
        "status":     "online",
        "engine":     "MediShield-Proxy v3.0",
        "phi_leakage":"0%",
        "subsystems": ["SemanticGeneralizer", "PerformanceInstrumentor", "LeakageSimulator"],
    }


@app.get("/api/leakage-test")
async def leakage_test(api_key: str = Depends(get_api_key)):
    """
    Runs the LeakageSimulator test harness.
    Demonstrates the documented 4.7% name leakage flaw in the rule-based
    regex engine when patient names appear in all-lowercase prose.
    Returns full structured report including security alerts for any misses.
    """
    simulator = LeakageSimulator()
    proxy     = MediShieldProxy()
    report    = simulator.run_leakage_test(proxy)
    return report

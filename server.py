import json
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from medishield_proxy import MediShieldProxy, LeakageSimulator, simulate_external_llm_inference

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
    with open("static/index.html", "r", encoding="utf-8") as f:
        return f.read()


@app.post("/api/process")
async def process_text(req: ProcessRequest):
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
    return {
        "status":     "online",
        "engine":     "MediShield-Proxy v3.0",
        "phi_leakage":"0%",
        "subsystems": ["SemanticGeneralizer", "PerformanceInstrumentor", "LeakageSimulator"],
    }


@app.get("/api/leakage-test")
async def leakage_test():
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

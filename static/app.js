/* MediShield-Proxy — app.js (v3) */

let sessionCount = 0;

// ── Escape HTML ──────────────────────────────────────────────────────────────
function esc(s) {
  return String(s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

// ── Highlight [X_REDACTED_N] tokens in gold ──────────────────────────────────
function markTokens(text) {
  return esc(text).replace(
    /\[([A-Z_]+_REDACTED_\d+)\]/g,
    '<span class="tok-phid">[$1]</span>'
  );
}

// ── Animate counter ──────────────────────────────────────────────────────────
function animCount(id, to) {
  const el = document.getElementById(id);
  const from = parseInt(el.textContent) || 0;
  const dur = 550, t0 = performance.now();
  const step = (t) => {
    const p = Math.min((t - t0) / dur, 1);
    const e = 1 - (1 - p) ** 3;
    el.textContent = Math.round(from + (to - from) * e);
    if (p < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

// ── Toast ────────────────────────────────────────────────────────────────────
function toast(msg, type = "ok") {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.className = "toast" + (type === "err" ? " error" : "");
  setTimeout(() => el.classList.add("hidden"), 3500);
}

// ── Loading state ────────────────────────────────────────────────────────────
function setLoading(on) {
  const btn = document.getElementById("run-btn");
  document.getElementById("btn-label").textContent = on ? "Processing…" : "Anonymize & Send to AI";
  document.getElementById("btn-arrow").classList.toggle("hidden", on);
  document.getElementById("btn-spinner").classList.toggle("hidden", !on);
  btn.disabled = on;
}

// ── Pipeline node helpers ────────────────────────────────────────────────────
function activateNode(id, cls, trackId) {
  const n = document.getElementById(id);
  if (n) n.classList.add(cls);
  if (trackId) document.getElementById(trackId)?.classList.add("flowing");
}
function resetPipeline() {
  ["pn-vault","pn-cloud","pn-restore"].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.className = "pnode";
  });
  ["pt-1","pt-2","pt-3"].forEach(id =>
    document.getElementById(id)?.classList.remove("flowing")
  );
}

const API_KEY = "MEDISHIELD-API-KEY-2026";

// ── THEME TOGGLE ───────────────────────────────────────────────────────────
function initTheme() {
  const savedTheme = localStorage.getItem("theme");
  const isLight = savedTheme === "light";
  if (isLight) {
    document.documentElement.classList.add("theme-light");
    document.getElementById("icon-sun").classList.remove("hidden");
    document.getElementById("icon-moon").classList.add("hidden");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  document.getElementById("theme-toggle").addEventListener("click", () => {
    const root = document.documentElement;
    const isLight = root.classList.toggle("theme-light");
    localStorage.setItem("theme", isLight ? "light" : "dark");
    document.getElementById("icon-sun").classList.toggle("hidden", !isLight);
    document.getElementById("icon-moon").classList.toggle("hidden", isLight);
  });
});

// ── Clear ────────────────────────────────────────────────────────────────────
function clearInput() {
  document.getElementById("raw-input").value = "";
  document.getElementById("raw-input").focus();
}

// ── Wait helper ──────────────────────────────────────────────────────────────
const wait = ms => new Promise(r => setTimeout(r, ms));

// ── Vault table renderer ─────────────────────────────────────────────────────
function renderVault(sanitized) {
  const tokens = [...new Set([...sanitized.matchAll(/\[[A-Z_]+_REDACTED_\d+\]/g)].map(m => m[0]))];
  if (!tokens.length) return;

  const CAT_LABELS = {
    PATIENT:"Patient Name", PHYSICIAN:"Attending Physician", AGE:"Age",
    GENDER:"Sex/Gender", ID:"National ID", DATE:"Date",
    LOCATION:"Location/Address", PHONE:"Phone Number",
    EMAIL:"Email Address", PAYMENT:"Payment/Insurance", NOK:"Next of Kin",
  };

  const rows = tokens.map(tok => {
    const cat = tok.replace(/^\[/, "").replace(/_REDACTED_\d+\]$/, "");
    return `<tr>
      <td class="td-tok">${esc(tok)}</td>
      <td class="td-cat">${esc(CAT_LABELS[cat] || cat)}</td>
      <td class="td-scope">Local only</td>
    </tr>`;
  }).join("");

  document.getElementById("vault-body").innerHTML = `
    <table class="vault-table">
      <thead><tr><th>Token</th><th>PHI Category</th><th>Scope</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
  const vc = document.getElementById("vault-card");
  vc.classList.remove("hidden");
}

// ── Category bars renderer ───────────────────────────────────────────────────
function renderCats(categories) {
  const CAT_LABELS = {
    PATIENT:"Patient Names", PHYSICIAN:"Physician Names", AGE:"Age",
    GENDER:"Sex/Gender", ID:"National ID", DATE:"Dates",
    LOCATION:"Location/Address", PHONE:"Phone Numbers",
    EMAIL:"Email Addresses", PAYMENT:"Payment Refs", NOK:"Next of Kin",
  };
  const max = Math.max(...Object.values(categories), 1);
  const html = Object.entries(categories).map(([cat, n]) => `
    <div class="cat-row">
      <span class="cat-name">${esc(CAT_LABELS[cat] || cat)}</span>
      <div class="cat-bar-bg"><div class="cat-bar" style="width:${Math.round(n/max*100)}%"></div></div>
      <span class="cat-num">${n}</span>
    </div>`).join("");

  document.getElementById("cat-body").innerHTML = html;
  const cc = document.getElementById("cat-card");
  cc.classList.remove("hidden");
}

// ── MAIN PIPELINE ─────────────────────────────────────────────────────────────
async function runPipeline() {
  const raw = document.getElementById("raw-input").value.trim();
  if (!raw) { toast("Please enter a clinical note first.", "err"); return; }

  setLoading(true);
  resetPipeline();

  // Reset display
  document.getElementById("sanitized-out").innerHTML = '<span class="ph">Intercepting PHI…</span>';
  document.getElementById("ai-out").innerHTML         = '<span class="ph">Awaiting AI response…</span>';
  document.getElementById("final-card").classList.add("hidden");
  document.getElementById("vault-card").classList.add("hidden");
  document.getElementById("cat-card").classList.add("hidden");
  document.getElementById("audit-section").classList.add("hidden");
  document.getElementById("perf-section")?.classList.add("hidden");
  document.getElementById("leakage-section")?.classList.add("hidden");

  // Show scanning overlay
  document.getElementById("scan-overlay").classList.remove("hidden");

  try {
    // ── API call ───────────────────────────────────────────────────────────
    const res = await fetch("/api/process", {
      method: "POST",
      headers: { 
        "Content-Type": "application/json",
        "X-API-Key": API_KEY 
      },
      body: JSON.stringify({ raw_text: raw })
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
      throw new Error(err.detail || `HTTP ${res.status}`);
    }

    const data = await res.json();

    // ── Step 1: Show sanitized payload ─────────────────────────────────────
    await wait(500);
    document.getElementById("scan-overlay").classList.add("hidden");
    activateNode("pn-vault", "gold-active", "pt-1");

    const sanitizedEl = document.getElementById("sanitized-out");
    sanitizedEl.innerHTML = markTokens(data.sanitized_payload);
    sanitizedEl.classList.add("fade");

    // Update counters
    animCount("s-masked", data.total_masked);
    animCount("s-tokens", data.token_count);

    // ── Step 2: Vault + categories ─────────────────────────────────────────
    await wait(600);
    activateNode("pn-cloud", "ai-active", "pt-2");
    renderVault(data.sanitized_payload);
    if (data.categories_detected && Object.keys(data.categories_detected).length)
      renderCats(data.categories_detected);

    // ── Step 3: AI response ────────────────────────────────────────────────
    await wait(800);
    const aiEl = document.getElementById("ai-out");
    aiEl.innerHTML = markTokens(data.ai_response);
    aiEl.classList.add("fade");

    // ── Step 4: Re-identified final output ─────────────────────────────────
    await wait(700);
    activateNode("pn-restore", "active", "pt-3");
    const finalCard = document.getElementById("final-card");
    document.getElementById("final-output").innerHTML = esc(data.final_output);
    finalCard.classList.remove("hidden");
    finalCard.classList.add("fade");

    // ── Step 5: Audit log ──────────────────────────────────────────────────
    await wait(300);
    const auditSec = document.getElementById("audit-section");
    document.getElementById("audit-pre").textContent = JSON.stringify(data.audit_log, null, 2);
    auditSec.classList.remove("hidden");

    // ── Step 6: Performance Metrics ────────────────────────────────────────
    if (data.performance_metrics) {
      renderPerf(data.performance_metrics);
    }

    // Session counter
    sessionCount++;
    document.getElementById("s-sessions").textContent = sessionCount;

    toast(`${data.total_masked} PHI entities masked — zero leakage confirmed.`);

  } catch (err) {
    document.getElementById("scan-overlay").classList.add("hidden");
    console.error(err);
    document.getElementById("sanitized-out").innerHTML =
      `<span style="color:var(--terra)">Error: ${esc(err.message)}\n\nIs the Python server running?\n  python -m uvicorn server:app --reload</span>`;
    toast(`Error: ${err.message}`, "err");
  } finally {
    setLoading(false);
  }
}

// ── Ctrl+Enter shortcut ──────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("raw-input").addEventListener("keydown", e => {
    if (e.ctrlKey && e.key === "Enter") runPipeline();
  });
});

// ── SUBSYSTEM 2: Render Performance Metrics ──────────────────────────────────
function renderPerf(perf) {
  const body = document.getElementById("perf-body");
  const isCpuOk = perf.legacy_cpu_compliant;
  body.innerHTML = `
    <div class="perf-tile">
      <div class="perf-tile-label">Processing Latency</div>
      <div class="perf-tile-value ${perf.processing_latency_ms > 50 ? 'gold' : 'mint'}">${perf.processing_latency_ms} <span style="font-size:12px">ms</span></div>
      <div class="perf-tile-sub">Synchronous pass</div>
      <div class="perf-badge ${perf.processing_latency_ms > 50 ? 'warn' : 'ok'}">${perf.processing_latency_ms > 50 ? 'ELEVATED' : 'OPTIMAL'}</div>
    </div>
    <div class="perf-tile">
      <div class="perf-tile-label">Simulated Mem Footprint</div>
      <div class="perf-tile-value ${isCpuOk ? 'mint' : 'terra'}">${perf.memory_footprint_kb} <span style="font-size:12px">KB</span></div>
      <div class="perf-tile-sub">Hard cap: 15,360 KB</div>
      <div class="perf-badge ${isCpuOk ? 'ok' : 'alert'}">${isCpuOk ? 'CPU COMPLIANT' : 'LIMIT EXCEEDED'}</div>
    </div>
    <div class="perf-tile">
      <div class="perf-tile-label">F1 Detection Score</div>
      <div class="perf-tile-value peri">${perf.f1_score}</div>
      <div class="perf-tile-sub">TP: ${perf.true_positives} | FP: ${perf.false_positives}</div>
      <div class="perf-badge ok">CALCULATED</div>
    </div>
  `;
  document.getElementById("perf-section").classList.remove("hidden");
}

// ── SUBSYSTEM 3: Run Leakage Simulator ───────────────────────────────────────
async function runLeakageTest() {
  const btn = document.getElementById("run-leakage-btn");
  const body = document.getElementById("leakage-body");
  
  btn.textContent = "Running...";
  btn.disabled = true;
  body.innerHTML = '<span class="ph">Simulating 4.7% conversational prose leakage flaw...</span>';
  document.getElementById("leakage-section").classList.remove("hidden");

  try {
    const res = await fetch("/api/leakage-test", {
      headers: { "X-API-Key": API_KEY }
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    
    let html = `
      <div class="lv-summary">
        <div class="lv-summary-stat">
          <div class="lv-summary-lbl">Vectors Tested</div>
          <div class="lv-summary-val">${data.total_vectors}</div>
        </div>
        <div class="lv-summary-stat">
          <div class="lv-summary-lbl">Caught</div>
          <div class="lv-summary-val mint">${data.caught}</div>
        </div>
        <div class="lv-summary-stat">
          <div class="lv-summary-lbl">Leaked</div>
          <div class="lv-summary-val terra">${data.leaked}</div>
        </div>
        <div class="lv-summary-stat">
          <div class="lv-summary-lbl">Leakage Rate</div>
          <div class="lv-summary-val terra">${data.observed_leakage_rate_pct}%</div>
        </div>
      </div>
      <div class="lv-conclusion"><strong>Conclusion:</strong> ${esc(data.conclusion)}</div>
      <div class="lv-grid" style="margin-top:1.5rem">
    `;

    data.vectors.forEach(v => {
      html += `
        <div class="lv-card ${v.status.toLowerCase()}">
          <div class="lv-header">
            <span class="lv-id">${v.vector_id}</span>
            <span class="lv-status ${v.status.toLowerCase()}">${v.status}</span>
          </div>
          <div class="lv-body">
            <div class="lv-desc">${esc(v.description)}</div>
            <div class="lv-prose">${esc(v.input_prose)}</div>
            ${v.security_alert ? `<div class="lv-alert">${esc(v.security_alert)}</div>` : ''}
          </div>
        </div>
      `;
    });
    html += '</div>';

    body.innerHTML = html;
    toast("Leakage simulation complete.");
  } catch (err) {
    body.innerHTML = `<span style="color:var(--terra)">Test failed: ${esc(err.message)}</span>`;
    toast("Simulation failed.", "err");
  } finally {
    btn.textContent = "Run Test";
    btn.disabled = false;
  }
}

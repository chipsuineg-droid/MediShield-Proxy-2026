# MediShield-Proxy
**Local AI Privacy Gateway for Healthcare**  
*Global South AI Safety Challenge 2026 — Africa Track*

MediShield-Proxy is a robust, lightweight Python proxy that runs entirely on a medical institution's local intranet. It acts as an intermediary layer between hospital personnel and external Large Language Models (LLMs). It intercepts, monitors, and completely anonymizes cross-border data leaks by masking patient demographic and clinical histories before they leave the secure local network.

## Key Features

1. **Multi-Pass NLP Masking Engine (v3)**
   - Pass 1: Deterministic labeled field extraction
   - Pass 2: Natural language sentence and pronoun comprehension
   - Pass 3: Universal identifier and alphanumeric sweeps
   - Pass 4: Regional dictionary sweeps (100+ African names and locations)

2. **Hierarchical Semantic Generalizer**
   - Defeats semantic re-identification attacks by mapping hyper-specific local clinic names and landmarks to abstracted, epidemiologically sound zone definitions (e.g., mapping `Epworth Clinic` to `Level 1 Healthcare Centre, Harare Metro Region`).

3. **Performance Instrumentation**
   - Synchronous, lightweight latency and memory tracking.
   - Constrained to `< 15 MB` memory footprint to guarantee compatibility with legacy clinical CPU hardware.

4. **Academic Leakage Simulation**
   - Integrates a dedicated test harness that explicitly demonstrates a documented 4.7% name leakage flaw inherent in pure rule-based regex pipelines when processing conversational prose. This validates the roadmap need for a transformer-based NER layer.

5. **Enterprise UI**
   - A warm, medical-grade, multi-stage pipeline dashboard displaying real-time tracking of masked tokens, vault state, semantic abstractions, and API transactions.

## Installation & Usage

1. **Prerequisites**
   - Python 3.8+
   - FastAPI and Uvicorn

2. **Setup**
   ```bash
   pip install fastapi uvicorn
   ```

3. **Run the Server**
   ```bash
   python -m uvicorn server:app --reload --port 8000
   ```

4. **Access Dashboard**
   - Open your browser to `http://localhost:8000`
   - Paste free-form or structured clinical notes and click **Anonymize & Send to AI**.

## Architecture
- `medishield_proxy.py`: Core NLP masking, semantic mapping, and token vault logic.
- `server.py`: FastAPI server layer.
- `static/`: Modern enterprise front-end with step-by-step pipeline visualizations.

## License
MIT

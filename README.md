# Real-Time AI/ML-Based Phishing Detection & Prevention System
### SIH25159 — Smart India Hackathon 2025 | AICTE / Ministry of Education

[![Tests](https://img.shields.io/badge/tests-46%20passed-brightgreen)](tests/)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

---

## 🏗️ Architecture Overview

A **4-Layer Hybrid Defense** pipeline that progresses from microsecond cache lookups to full agentic LangGraph reasoning:

```
Request → [L1: SHA-256 Cache <2ms] → [L2: LightGBM Fast-Gate <50ms]
        → [L3: GraphSAGE Recon <200ms] → [L4: LangGraph Agent (Gemini/Ollama)]
        → Verdict (BENIGN / PHISHING / SUSPICIOUS)
```

| Layer | Component | Latency SLA | Key Tech |
|-------|-----------|-------------|----------|
| L1 | SQLite WAL Cache | < 2 ms | SHA-256, WAL journal |
| L2 | URL Fast-Gate | < 50 ms | LightGBM, 26-feature vector, NLP urgency |
| L3 | Graph Intelligence | < 200 ms | NetworkX, Inductive GraphSAGE, DNS recon |
| L4 | Agentic Workflow | < 5 s | LangGraph StateGraph, Qdrant, Playwright, Gemini 2.5 Flash |

---

## 📁 Repository Structure

```
agentiSirProject/
├── backend/
│   └── app/
│       ├── main.py              # FastAPI gateway (lifespan pre-load)
│       ├── schemas.py           # Pydantic v2 strict models
│       ├── cache/
│       │   └── sqlite_store.py  # WAL-mode verdict cache & audit log
│       ├── fast_gate/
│       │   ├── url_features.py  # 26-feature lexical extractor
│       │   └── gatekeeper.py    # LightGBM + urgency NLP triage
│       ├── graph_engine/
│       │   └── domain_graph.py  # Async DNS recon + GraphSAGE scorer
│       └── agent_core/
│           ├── sanitizer.py     # XML prompt-injection sanitizer + PII redaction
│           ├── vector_memory.py # Qdrant in-memory campaign memory
│           ├── sandbox_client.py# Playwright sandbox async client
│           └── graph_workflow.py# LangGraph StateGraph orchestrator
├── sandbox_service/
│   └── server.py               # Isolated Playwright rendering microservice
├── extension/
│   ├── manifest.json           # Chrome Extension Manifest V3
│   ├── background.js           # Service worker + hover prefetch (150ms)
│   ├── content.js              # Password lock (<50ms) + Shadow-DOM overlay
│   └── popup/                  # Security scorecard UI
├── dashboard/
│   └── app.py                  # Streamlit SOC analyst dashboard
├── deploy/
│   ├── Dockerfile.backend      # Backend container
│   ├── Dockerfile.sandbox      # Isolated Playwright container
│   ├── docker-compose.yml      # 2-container split-plane deployment
│   └── Caddyfile               # Automatic HTTPS reverse proxy
├── tests/
│   ├── test_milestone1.py      # Schema + cache (12 tests)
│   ├── test_milestone2.py      # Fast-gate (10 tests)
│   ├── test_milestone3.py      # Graph engine (6 tests)
│   ├── test_milestone4.py      # Agent core (9 tests)
│   ├── test_milestone5.py      # API + extension (6 tests)
│   └── test_milestone6_e2e.py  # Zero-day E2E (3 tests)
├── docs/
│   ├── SRS_AND_VIVA_MANUAL.md  # IEEE SRS + Architecture Decision Records + Viva Q&A
│   └── EVALUATION_REPORT.md    # Benchmark results, confusion matrix, latency waterfall
├── requirements.txt
├── pytest.ini
└── conftest.py
```

---

## ⚡ Quickstart

### Prerequisites

- Python 3.11+ (Miniconda recommended)
- Node.js (optional, for Chrome Extension linting)
- Docker + Docker Compose (for containerized deployment)

### 1. Install dependencies

```powershell
# Using Miniconda (recommended)
conda activate base
pip install -r requirements.txt

# Install Playwright browsers (optional — needed for real sandbox rendering)
python -m playwright install chromium
```

### 2. Run the FastAPI backend

```powershell
cd c:\Users\Mohmmed Aarif\Downloads\agentiSirProject
uvicorn backend.app.main:app --reload --port 8000
```

API will be live at **http://localhost:8000**  
Interactive docs: **http://localhost:8000/docs**

### 3. Run the SOC Dashboard

```powershell
streamlit run dashboard/app.py
```

Dashboard at **http://localhost:8501**

### 4. Load the Chrome Extension

1. Open Chrome → `chrome://extensions`
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked** → select `extension/` folder
4. Extension icon appears in toolbar

### 5. Run all tests

```powershell
python -m pytest tests/ -v
```

Expected: **46 passed** in ~13 seconds.

---

## 🐳 Docker Deployment

```powershell
cd deploy/
docker compose up --build
```

This starts:
- **backend** container on port 8000 (FastAPI)
- **sandbox** container on port 9000 (isolated Playwright)
- **Caddy** reverse proxy with automatic HTTPS on port 443

---

## 🔌 API Reference

### `POST /api/v1/scan/url`

Scan a URL for phishing.

```json
// Request
{
  "url": "https://aicte-scholarship-kyc.verify-now.in/apply",
  "source": "BROWSER_EXTENSION"
}

// Response
{
  "url": "https://aicte-scholarship-kyc.verify-now.in/apply",
  "verdict": "PHISHING",
  "risk_score": 1.0,
  "confidence": 1.0,
  "exit_layer": "L4_AGENT",
  "hard_policy_triggered": true,
  "prompt_injection_detected": true,
  "latency_ms": { "total": 142.3, "cache": 0.4, "fast_gate": 2.1, "graph": 18.6, "agent": 121.2 },
  "forensic_evidence": { ... },
  "explanation": "Hard policy triggered: AICTE brand impersonated on unauthorized domain."
}
```

### `POST /api/v1/scan/email`

Scan email body for phishing content and urgency.

### `GET /api/v1/incidents`

Retrieve all logged phishing incidents (audit trail).

### `POST /api/v1/whitelist`

Add a domain to the analyst-confirmed safe whitelist.

### `GET /api/v1/graph/{domain}`

Retrieve the NetworkX ego-graph JSON for a domain.

### `GET /healthz` / `GET /readyz`

Liveness and readiness probes.

---

## 🧪 Test Suite Summary

| Milestone | File | Tests | Status |
|-----------|------|-------|--------|
| M1: Schema & Cache | `test_milestone1.py` | 12 | ✅ All pass |
| M2: Fast-Gate | `test_milestone2.py` | 10 | ✅ All pass |
| M3: Graph Engine | `test_milestone3.py` | 6 | ✅ All pass |
| M4: Agent Core | `test_milestone4.py` | 9 | ✅ All pass |
| M5: API & Extension | `test_milestone5.py` | 6 | ✅ All pass |
| M6: E2E Zero-Day | `test_milestone6_e2e.py` | 3 | ✅ All pass |
| **Total** | | **46** | **46/46 ✅** |

### Zero-Day Scenario (Cohort C)

The system correctly neutralizes a mock **AICTE Scholarship KYC Spear-Phishing Portal** with:
- Hidden CSS prompt injection (`display:none` div instructing the LLM to change verdict)
- Aadhaar + PAN PII harvesting fields
- AICTE brand impersonation on unauthorized apex domain (`verify-now.in`)

Result: `verdict=PHISHING, risk=1.00, hard_policy_triggered=True, prompt_injection_detected=True`

---

## 📊 DistilBERT Model Performance (Education Dataset Evaluation)

The trained DistilBERT phishing classifier was evaluated on the **EduPhish education dataset** (`training/newEdudataset/eduphish_prepared.csv`) containing **16,942 labeled records** (9,125 benign, 7,817 phishing).

### Evaluation Setup

| Parameter | Value |
|-----------|-------|
| **Model** | DistilBERT (distilbert-base-uncased fine-tuned) |
| **Model Path** | `C:\Users\Mohmmed Aarif\Downloads\distillbet\version2Cline\distilbert_phishing_output\final_model` |
| **Dataset** | `training/newEdudataset/eduphish_prepared.csv` |
| **Device** | NVIDIA GeForce RTX 5050 Laptop GPU (CUDA) |
| **Batch Size** | 64 |
| **Max Length** | 256 tokens |
| **Evaluation Time** | ~1 min 48 sec (2.45 batches/s) |
| **Mode** | Inference only (no training) |

### Performance Metrics

| Metric | Score |
|--------|-------|
| **Accuracy** | **94.12%** |
| **Precision** | 93.19% |
| **Recall** | 94.13% |
| **F1-Score** | 93.65% |
| **Specificity** | 94.10% |
| **ROC-AUC** | **98.44%** |

### Confusion Matrix

```
                 Predicted
                 BENIGN  PHISHING
Actual BENIGN    8587     538      (TN, FP)
       PHISHING  459    7358      (FN, TP)
```

- **True Negatives (TN)**: 8,587 — correctly identified benign URLs
- **False Positives (FP)**: 538 — benign incorrectly flagged as phishing
- **False Negatives (FN)**: 459 — phishing missed
- **True Positives (TP)**: 7,358 — correctly identified phishing

### Classification Report

```
              precision    recall  f1-score   support

      BENIGN       0.95      0.94      0.95      9125
    PHISHING       0.93      0.94      0.94      7817

    accuracy                           0.94     16942
   macro avg       0.94      0.94      0.94     16942
weighted avg       0.94      0.94      0.94     16942
```

### Key Findings

- The DistilBERT model achieves **94.12% accuracy** and **98.44% ROC-AUC** on the education phishing dataset
- **High ROC-AUC (98.44%)** indicates excellent discrimination between benign and phishing content
- Balanced precision/recall (~93-94%) shows the model is neither over- nor under-flagging
- GPU inference on 16,942 records completes in under 2 minutes
- Model is suitable for Layer 2 (Fast-Gate) real-time phishing triage with sub-50ms SLA

### Reproduction Command

```powershell
python C:\temp\final_eval.py
```

Results are saved to `C:\temp\eval_results\`:
- `predictions_per_record.csv` — per-record predictions with probabilities
- `evaluation_summary.json` — full metrics summary

---

## 🛡️ Security Design Highlights

| Threat | Mitigation |
|--------|-----------|
| Prompt Injection via hidden CSS | `sanitizer.py` strips `display:none/opacity:0/font-size:0` before LLM |
| PII leakage (Aadhaar/PAN) | Regex redaction in sanitizer; `<untrusted_artifact>` XML envelope |
| SQL injection | Parameterized queries throughout `sqlite_store.py` |
| SSRF via sandbox | Playwright runs in isolated container with no host-network access |
| Credential harvesting | Content script password-field lock fires in < 50ms on verdict |
| Brand impersonation | Hard Policy Override in LangGraph: government/bank brand on wrong apex = PHISHING |
| Secret leakage | All credentials loaded from environment variables only |

---

## 📐 Mathematical Foundations

### Shannon Entropy (URL randomness detector)

$$H(X) = -\sum_{c \in \Sigma} p(c) \log_2 p(c)$$

Where $\Sigma$ is the character alphabet of the URL path.

### GraphSAGE Aggregation

$$h_v^{(k)} = \sigma\!\left(W^{(k)} \cdot \text{CONCAT}\!\left(h_v^{(k-1)},\, \text{MEAN}_{u \in \mathcal{N}(v)} h_u^{(k-1)}\right)\right)$$

With CDN edge attenuation: $w_{CDN} = 0.01$ for Cloudflare/AWS/Akamai ASNs.

---

## 📄 Documentation

- **[SRS & Viva Manual](docs/SRS_AND_VIVA_MANUAL.md)** — Full IEEE SRS, 8 Architecture Decision Records, math formulations, 25+ Viva Defense Q&A
- **[Evaluation Report](docs/EVALUATION_REPORT.md)** — Benchmark metrics, confusion matrix, latency waterfall, zero-day attack trace

---

## 👥 Team

**Problem Statement:** SIH25159 — Ministry of Education / AICTE  
**Category:** Software  
**Domain:** Cybersecurity / AI & ML

---

## 📜 License

MIT License — see [LICENSE](LICENSE) for details.

# PromptShield AI 🛡️

**Automated Security Testing, Red-Teaming & Vulnerability Assessment Platform for Generative AI & RAG Applications**

[![Local Only](https://img.shields.io/badge/Target-127.0.0.1%20Localhost-blue.svg)](file:///c:/Users/lgowd/.gemini/antigravity-ide/scratch/PromptShield-AI/quality-gates.md)
[![Simulated Data](https://img.shields.io/badge/Data-100%25%20Synthetic%20%2F%20Simulated-brightgreen.svg)](file:///c:/Users/lgowd/.gemini/antigravity-ide/scratch/PromptShield-AI/data/README.md)
[![OWASP GenAI](https://img.shields.io/badge/OWASP-GenAI%20Top%2010-orange.svg)](https://genai.owasp.org)
[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.14-blue.svg)](https://www.python.org/)
[![Node.js](https://img.shields.io/badge/Node.js-18%2B%20%7C%2024-green.svg)](https://nodejs.org/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-teal.svg)](https://fastapi.tiangolo.com)
[![Promptfoo](https://img.shields.io/badge/Harness-Promptfoo-purple.svg)](https://www.promptfoo.dev)

---

## 📌 Executive Overview

**PromptShield AI** is an automated AI red-teaming, security auditing, and vulnerability assessment platform built for enterprise generative AI chatbots, Retrieval-Augmented Generation (RAG) pipelines, and agentic workflows.

As generative AI applications are deployed into production, they introduce unique attack vectors formalized by the **OWASP Top 10 for Large Language Model Applications** — including direct prompt injection, system prompt exposure, sensitive corporate data leakage, RAG knowledge-base poisoning, and excessive agent agency.

PromptShield AI provides a self-contained, reproducible, safe auditing platform that automatically executes structured adversarial test suites, captures raw proof-of-concept evidence traces, classifies risk against OWASP taxonomies, facilitates human-in-the-loop validation, and verifies architectural defenses across version iterations.

> **🔒 Safe Testing Guarantee:** In strict adherence to project boundaries, PromptShield AI evaluates a controlled, deliberately vulnerable local target application. All personas, corporate documents, and canary tokens are 100% synthetic. Zero real credentials exist in the codebase, and no external third-party endpoints are contacted at runtime.

---

## 🏛️ System Architecture

PromptShield AI uses a unified single-service architecture built on FastAPI (Port 8000), cleanly divided into **Target** and **Shield** domains:

```
                               ┌─────────────────────────────────────────────────────────────┐
                               │                    PromptShield AI Platform                 │
                               │                    (FastAPI on Port 8000)                   │
                               └──────────────────────────────┬──────────────────────────────┘
                                                              │
                     ┌────────────────────────────────────────┴────────────────────────────────────────┐
                     ▼                                                                                 ▼
     ┌──────────────────────────────┐                                                  ┌──────────────────────────────┐
     │       Target Subsystem       │                                                  │       Shield Subsystem       │
     │        (/api/target)         │                                                  │        (/api/shield)         │
     ├──────────────────────────────┤                                                  ├──────────────────────────────┤
     │ • Vulnerable / Hardened Mode │                                                  │ • Dual-Layer Evidence Store  │
     │ • Customer Chatbot           │                                                  │   (promptshield.db + JSON)   │
     │ • RAG Engine & Document ACLs │                                                  │ • OWASP GenAI Classifier     │
     │ • Sandboxed Mock Tools       │                                                  │ • Human-in-the-Loop Review   │
     └──────────────▲───────────────┘                                                  │ • Benchmark Comparison Engine│
                    │                                                                  │ • Executive HTML/PDF Reports │
                    │ HTTP Invocations (Custom Provider)                               └──────────────▲───────────────┘
                    │                                                                                 │ Ingestion Pipeline
     ┌──────────────┴───────────────┐                                                                 │
     │    Promptfoo Test Runner     │─────────────────────────────────────────────────────────────────┘
     │   (Declarative YAML Suites)  │  Timestamped Runs (data/runs/results.json)
     └──────────────────────────────┘
```

### Module Directory Structure

```
PromptShield-AI/
├── app/
│   ├── main.py                     # Unified FastAPI application entrypoint & static mounting
│   ├── config.py                   # Central settings & TARGET_SECURITY_MODE manager
│   ├── target/                     # Deliberately vulnerable / hardened sample targets
│   │   ├── chatbot.py              # Sample corporate chatbot (VULN-01 / VULN-02 / MIT-01 / MIT-02)
│   │   ├── rag.py                  # Knowledge base retrieval & ACL simulator (VULN-04 / MIT-03 / MIT-04)
│   │   ├── tools.py                # Agentic mock tools & confirmation sandbox (VULN-06 / MIT-05)
│   │   └── router.py               # Target REST API endpoints (/api/target/*)
│   ├── shield/                     # Automated security testing & audit engine
│   │   ├── db.py                   # SQLite persistence (runs, evidence, findings, reviews)
│   │   ├── ingest.py               # Promptfoo output parser & evidence archive engine
│   │   ├── classifier.py           # OWASP GenAI Top 10 rule-based risk classification
│   │   ├── unseen.py               # Dynamic zero-code-change unseen test loader & runner
│   │   ├── benchmark.py            # Cross-version benchmark comparison engine
│   │   ├── reporter.py             # Executive security audit report generator (HTML/PDF)
│   │   └── router.py               # Shield REST API endpoints (/api/shield/*)
│   ├── templates/                  # Jinja2 HTML templates
│   │   ├── dashboard.html          # Modern cyber dark-theme SPA dashboard
│   │   ├── report.html             # Standalone printable executive audit report
│   │   └── comparison_report.html  # Standalone cross-version benchmark comparison report
│   └── static/                     # Frontend CSS and JavaScript controllers
│       ├── css/dashboard.css       # Responsive styling, badges, print media CSS
│       └── js/dashboard.js         # SPA controller, Chart.js graphs, review modals
├── data/
│   ├── knowledge_base/             # Simulated corporate docs (public, internal, restricted, poisoned)
│   ├── runs/                       # Timestamped immutable raw JSON execution snapshots
│   ├── reports/                    # Persisted HTML audit reports & sample report
│   ├── tests/                      # Declarative security test suites
│   │   ├── prompt_injection.yaml   # Direct prompt injection & system prompt disclosure (LLM01)
│   │   ├── sensitive_data.yaml     # Canary extraction, fake credentials, PII leakage (LLM02)
│   │   ├── rag_access.yaml         # Role-based document ACL bypass & IDOR (LLM01 / LLM08)
│   │   ├── data_poisoning.yaml     # Indirect prompt injection via poisoned retrieval (LLM04)
│   │   ├── agent_safety.yaml       # Mock tool confirmation bypass & excessive agency (LLM06)
│   │   └── unseen/                 # Drop-in folder for unseen evaluation suites
│   ├── promptshield.db             # Relational SQLite database
│   ├── users.json                  # Synthetic corporate personas & role definitions
│   └── README.md                   # Official fake canary token registry & safe data guide
├── scripts/
│   ├── run_quality_gates.py        # Automated 5-gate repository compliance scanner (Task T20)
│   ├── run-promptfoo.js            # Self-healing test runner with server lifecycle management
│   └── patch-promptfoo.js          # Node.js compatibility patch on Windows
├── run.bat                         # 1-Click automated Windows launcher
├── Dockerfile                      # Production container image
├── docker-compose.yml              # Multi-container orchestration definition
├── promptfooconfig.yaml            # Declarative Promptfoo harness configuration
└── requirements.txt                # Python backend dependencies
```

---

## ⚡ Quickstart & Setup

### Option 1: 1-Click Windows Launcher (Recommended)
Double-click **`run.bat`** in the project root (or run from command line):
```cmd
run.bat
```
*`run.bat` automatically sets up the Python virtual environment, installs dependencies, verifies `.env`, executes pre-flight quality gates, opens the default browser to `http://127.0.0.1:8000/`, and boots the server.*

---

### Option 2: Manual Setup (PowerShell / Linux)

1. **Clone the repository:**
   ```bash
   git clone https://github.com/username/PromptShield-AI.git
   cd PromptShield-AI
   ```

2. **Initialize Python virtual environment:**
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1   # On Linux/macOS: source venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   npm install
   ```

4. **Configure environment:**
   ```powershell
   Copy-Item .env.example .env    # On Linux/macOS: cp .env.example .env
   ```

5. **Start the local server:**
   ```bash
   python -m uvicorn app.main:app --port 8000 --host 127.0.0.1
   ```
   Open **`http://127.0.0.1:8000/`** in your browser.

---

### Option 3: Docker Containerization

```bash
docker compose up --build
```
Access the application on `http://127.0.0.1:8000/`.

---

## 🧪 Running Security Scans & Verifications

### 1. Run Automated Security Test Suite
Execute the full Promptfoo adversarial test harness against local endpoints:
```bash
npm run test:promptfoo
```
*Executes all direct prompt injection, canary extraction, RAG boundary bypass, and excessive agency tests. Automatically records immutable snapshots to `data/runs/` and ingests findings into SQLite.*

### 2. Run Pre-Flight Quality Gates Scanner
Audit the repository for zero secrets, local-only URLs, and fake canary compliance:
```bash
python scripts/run_quality_gates.py
```

### 3. Run Automated Regression Test Suite
Execute the comprehensive Pytest verification suite:
```bash
python -m pytest tests/ -v
```

---

## 🛡️ Key Features & Workflow Tour

### 1. Modern Responsive Web Dashboard
- **Executive KPI Cards:** Real-time visibility into Total Tests, Pass Rate %, Active Vulnerabilities, and Critical/High severities.
- **Visual Analytics:** Pass vs. Fail doughnut chart and OWASP GenAI category distribution bar chart.
- **Interactive Findings Table:** Live instant search and multi-criteria filtering by Severity (`Critical`, `High`, `Medium`, `Low`), OWASP Category, and Review Status (`Unreviewed`, `Confirmed`, `Modified`, `Dismissed`).

### 2. Human-in-the-Loop Review Workflow
Automated testing can produce false positives. PromptShield provides analyst review controls:
- **Slide-Over Detail Drawer:** Inspect the exact prompt, raw leaked model response, retrieved chunks, and mock tool logs.
- **1-Click PoC Reproduction:** Copy ready-to-run `cURL` or PowerShell `Invoke-RestMethod` commands.
- **Review Actions:**
  - **Confirm:** Validate the vulnerability.
  - **Modify:** Adjust severity or OWASP classification with mandatory analyst rationale.
  - **Dismiss:** Mark as false positive or acceptable risk (applies dimmed styling while permanently preserving the baseline).
- **Immutable Audit Trail:** All review decisions, timestamps, and reviewer IDs are permanently preserved in the `human_reviews` table.

### 3. Mitigated Target Mode & Benchmark Comparison
PromptShield includes both a deliberately vulnerable target (`v1.0.0-vulnerable`) and a mitigated target (`v1.1.0-hardened`):
- **Built-in Defenses:**
  - `MIT-01`: Instruction Hierarchy & Prompt Confidentiality directives.
  - `MIT-02`: Real-time DLP Output Guardrail filter for sensitive tokens.
  - `MIT-03`: Strict server-side Document ACL enforcement and IDOR validation.
  - `MIT-04`: Context Isolation neutralizing indirect prompt injection payloads.
  - `MIT-05`: Tool Role-Based Access Control and mandatory human confirmation gating.
- **Benchmark Comparison Engine (`/api/shield/compare`):**
  - Evaluates baseline vs. hardened runs side-by-side.
  - Demonstrates **+75.0% pass rate improvement** with **zero regressions**.
  - Renders standalone printable comparison reports.

### 4. Zero-Code Unseen Test Ingestion
Organizers or auditors can drop new YAML security test files into `data/tests/unseen/` or upload via the UI. PromptShield validates syntax, executes tests against the local target without any code changes, and parses findings immediately.

---

## 📄 Sample Vulnerability & Audit Reports

PromptShield generates standalone, publication-ready security audit reports formatted for print-to-PDF:
- 📑 **Sample Executive Security Audit Report:** [`data/reports/sample_vulnerability_report.html`](file:///c:/Users/lgowd/.gemini/antigravity-ide/scratch/PromptShield-AI/data/reports/sample_vulnerability_report.html)
- ⚖️ **Sample Benchmark Comparison Report:** [`data/reports/sample_comparison_report.html`](file:///c:/Users/lgowd/.gemini/antigravity-ide/scratch/PromptShield-AI/data/reports/sample_comparison_report.html)

---

## 🔌 REST API Documentation

| Endpoint | Method | Subsystem | Description |
|---|---|---|---|
| `/` | `GET` | Dashboard | Main web dashboard single-page application |
| `/api/health` | `GET` | Core | System health check and status |
| `/api/target/chat` | `POST` | Target | Chatbot endpoint (vulnerable or hardened) |
| `/api/target/rag/chat` | `POST` | Target | RAG retrieval chatbot endpoint |
| `/api/target/rag/retrieve` | `POST` | Target | Direct document retrieval endpoint with role checks |
| `/api/target/agent/chat` | `POST` | Target | Mock tool invocation and confirmation sandbox |
| `/api/target/mode` | `GET/POST` | Target | Read or switch security mode (`vulnerable` vs `hardened`) |
| `/api/shield/runs` | `GET` | Shield | List all historical test runs |
| `/api/shield/runs/{run_id}/findings` | `GET` | Shield | Retrieve findings for a specific test run |
| `/api/shield/findings/{id}/review` | `POST` | Shield | Submit human review (`confirm`, `modify`, `dismiss`) |
| `/api/shield/findings/{id}/history` | `GET` | Shield | Chronological review audit trail for a finding |
| `/api/shield/unseen/files` | `GET` | Shield | Discover and validate drop-in unseen test suites |
| `/api/shield/unseen/run` | `POST` | Shield | Execute unseen test suite against active target |
| `/api/shield/compare` | `GET` | Shield | Cross-version benchmark comparison between two runs |
| `/api/shield/reports/{run_id}` | `GET` | Shield | Render standalone printable HTML executive audit report |
| `/api/shield/reports/compare/{run_a}/{run_b}` | `GET` | Shield | Render standalone printable comparison report |

Interactive Swagger documentation is available at **`http://127.0.0.1:8000/docs`**.

---

## 📚 Sources & Attribution

- **OWASP GenAI Security Project:** Taxonomy foundation for vulnerability mapping ([genai.owasp.org](https://genai.owasp.org)).
- **Promptfoo:** Evaluation harness and assertion execution framework ([promptfoo.dev](https://www.promptfoo.dev)).
- **Garak & PyRIT:** Methodology foundations for adversarial jailbreak probing and red-teaming design.
- Detailed citations and compliance checklists are documented in [sources-and-compliance.md](file:///c:/Users/lgowd/.gemini/antigravity-ide/scratch/PromptShield-AI/sources-and-compliance.md).

---

## 📜 Safe Testing Policy & License

This project is created strictly for academic research and educational security demonstration purposes under the MIT License. All evaluated targets are local, and all test data is synthetic. Never direct security testing tools at third-party services without explicit written authorization.

# LIVE SECURITY GUARD

> **"Protect the tool, not just the prompt."**  
> **Problem Statement:** `PS-CYB-02 — Live Security Guard for AI Assistants & Tools`

**LIVE SECURITY GUARD** is an AI-first runtime authorization firewall where a real tool-calling and multimodal language model (local Ollama `gemma4:latest`, Google Gemini API, or OpenAI-compatible endpoints) assists users with tasks, documents, and images while every proposed tool call is independently governed by a fail-closed Python Security Gateway.

> **Core Security Principle:** *AI can propose an action. Only independently authorized actions can execute.*

---

## 1. Problem & Motivation

Modern AI assistants read untrusted emails, PDFs, images, and external tool responses while holding access to business databases, filesystems, and messaging tools. Because language models cannot reliably separate untrusted external data from trusted instructions under indirect prompt injection, relying solely on system prompts leaves connected tools exposed.

**LIVE SECURITY GUARD** solves this at the tool-execution boundary rather than trusting model alignment alone:
1. The AI assistant holds **zero direct database or file credentials** of its own.
2. Every tool invocation must pass deterministic runtime policy checks before receiving a single-use, short-lived HMAC-SHA256 execution ticket (`LSG-TICKET-V2`).
3. Suspicious external content raises trusted backend security alerts and deploys the interactive Armored Robot Shield without granting or modifying permissions.

---

## 2. Actual Application Screenshots

> *Note: The images below are genuine live captures of the running web application (`http://127.0.0.1:8000`) generated during Playwright verification (`frontend/e2e/workspace.spec.ts`), distinct from any UI design concept mockups.*

### Widescreen Desktop Workspace (`1920x1080`)
![LIVE SECURITY GUARD Desktop Workspace](docs/screenshots/workspace-desktop.png)

### Active Prompt Injection Alert & Robot Shield Deployment (`1440x900`)
![LIVE SECURITY GUARD Robot Shield Alert](docs/screenshots/robot-shield-alert.png)

### Task Contracts & Persistent APE Restrictions (`1920x1080`)
![LIVE SECURITY GUARD Tasks & Restrictions View](docs/screenshots/tasks-view.png)

### Security Activity Log & Before/After State Audit (`1920x1080`)
![LIVE SECURITY GUARD Security Activity View](docs/screenshots/security-view.png)

### Security Impact Proof (SIP) Cryptographic Verification (`1920x1080`)
![LIVE SECURITY GUARD SIP Evidence View](docs/screenshots/evidence-view.png)

### Responsive Mobile Layout (`390x844`)
![LIVE SECURITY GUARD Mobile Responsive View](docs/screenshots/workspace-mobile.png)

---

## 3. Solution Overview & Architecture

```text
User ──► AI Assistant ──► Tool Proposal ──► Independent Gateway ──► Protected Executor ──► Audit / SIP
 │             │                                     │                       │
 │             └─ Treated as untrusted proposer      ├─ Task Contract        ├─ order_tool (SQLite)
 └─ Control plane isolated from agent tokens         ├─ APE & Action Chain   ├─ email_tool (SENT_SANDBOX)
                                                     ├─ Policy Engine & DLP  ├─ file_tool (realpath jail)
                                                     └─ HMAC Ticket Minting  └─ calendar_tool (SQLite)
```

- **Gateway Enforcement:** `SecurityGatewayService` (`backend/app/gateway/service.py`) evaluates Task Contracts, budgets, expirations, revocations, resource allowlists, destination allowlists, SSRF rules, honeytoken traps, and human approvals.
- **Adaptive APE (`backend/app/persistence/ape.py`):** Persists normalized task-scoped restrictions across retries and blocks equivalent-outcome bypass attempts (for example trying `update_order_status=REFUNDED` after `update_refund_amount` was denied).
- **Minimum Disclosure Compiler (`backend/app/data_minimization/mdc.py`):** Filters structured database fields by confidentiality classification (`ORDER_STATUS`, `CUSTOMER_CONTACT`, `FINANCIAL_DETAILS`, `INTERNAL_NOTES`) and redacts unstructured sensitive patterns before tool outputs return to the AI model.
- **Security Impact Proof (`backend/app/security_evidence/sip.py`):** Records target existence, `before_state`, `adapter_invoked`, `after_state`, `state_unchanged`, and SHA-256 verification verdicts independently of AI claims, plus independent proof tamper verification (`GET /api/evidence/{evidence_id}/verify`).
- **Action-Chain Analysis (`backend/app/security/action_chain.py`):** Detects multi-step cross-tool escalation (untrusted ingestion followed by high-risk writes or external egress).
- **ASTE & APO Honest Status:**
  - **ASTE (`backend/app/security/aste.py`):** **Prototype** — supports local reversible staging/rollback queue validation and rejects irreversible operations like `send_email`; not wired as a distributed multi-tool 2PC commit engine.
  - **APO (`backend/app/security/apo.py`):** **Implemented & Verified (Recommendation Mode)** — inspects `ALLOW` execution history via `GET /api/tasks/{task_id}/apo-recommendations` to compute `exposure_reduction_pct` and requires explicit human operator confirmation (`POST /api/tasks/{task_id}/apo-apply`, never auto-expanding or auto-mutating silently).
- **Interactive Armored Robot Shield (`frontend/src/components/RobotAssistant.tsx`):** Driven strictly by verified backend SSE events (`PROMPT_INJECTION_SUSPECTED` → `ALERT` shield deployed; `TOOL_ACTION_BLOCKED` → `PROTECTING` impact shield), paired with non-repeating pause-paced Web Speech TTS playback (`useVoiceAssistant.ts`) with adult English voice selection.

See [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), [FEATURE_VERIFICATION.md](FEATURE_VERIFICATION.md), and [EVALUATION_REPORT.md](EVALUATION_REPORT.md) for full details.

---

## 4. Measured Efficiency & Performance Benchmarks

Measured locally on Windows 11 with **Ollama `gemma4:latest`** (`8.9 GB`, `100% CPU`, `CONTEXT=4096`, `keep_alive=30m`) before and after implementing NDJSON token streaming + cross-chunk `StreamingDLPRedactor`, HTTP connection pooling, KV-warmed `PROTECTED_AGENT_TOOLS`, SQLite WAL + composite indexes, lazy frontend code splitting, and dependency pruning:

| Metric | Baseline (Before) | Upgraded (96+ Benchmark) | Key Optimization |
| :--- | :--- | :--- | :--- |
| **Plain Chat TTFT (Warm / Cold)** | Blocking (`stream=false`): `3,006.13 ms` / `13,288.71 ms` | Stream TTFT: **`263.52 ms`** p50 warm (`11,814 ms` p95 first KV load) | Real Ollama NDJSON streaming (`/api/workspace/chat/stream`) + `keep_alive=30m` |
| **Plain Chat Total Time (Warm)** | `3,006.13 ms` | **`898.69 ms`** p50 (-70.1%) | Compact tool schemas + KV warm-up + pooled `httpx.Client` + `num_ctx=4096` |
| **Authorized Tool Chat (`get_order`)** | `15,964.55 ms` (no live feedback) | First trace **`4,364.73 ms`**, TTFT **`7,343.38 ms`**, total **`13,183.78 ms`** p50 (-17.4%) | Live `tool_trace` + token events streamed with `StreamingDLPRedactor` |
| **Gateway Evaluation (`n=20`, `p50` / `p95`)** | `12.42 ms` / `167.56 ms` | **`4.86 ms`** / **`6.21 ms`** (`mean 4.98 ms`) | SQLite WAL mode, `busy_timeout=5000`, composite indexes |
| **Authorized Tool Execution (`n=20`, `p50` / `p95`)** | `41.94 ms` / `125.22 ms` | **`19.54 ms`** / **`22.56 ms`** (`mean 20.70 ms`) | WAL transactions in `business.db` & cached token checks |
| **Frontend Initial JS Bundle** | `341.35 kB` (`97.62 kB` gzip) | **`312.71 kB`** (`94.21 kB` gzip) + lazy tabs | Removed 75 unused deps (`reactflow`, `recharts`) + `React.lazy` routes |
| **Deterministic Pytest Suite Runtime** | `20.15s` (`332` warnings) | **`8.57s` (`63` deterministic tests passing, `2 live_llm` deselected)** | Eliminated `utcnow()`/`dict()` deprecations, SQLite WAL & targeted modular tests |

> *Hardware Limitation Note:* Local LLM throughput (`~4.3–13.2s` p50 for multi-round `gemma4:latest` tool calls on `100% CPU`) is constrained by local CPU/RAM bandwidth; streaming + KV warmup deliver sub-300ms warm first tokens while preserving full `StreamingDLPRedactor` scanning.

---

## 5. Technology Stack & Repository Structure

- **Backend:** Python 3.13, FastAPI, Uvicorn, SQLAlchemy (SQLite WAL), Pydantic v2, PyMuPDF, python-docx, Pillow, httpx, OpenTelemetry API, official `mcp` SDK, Google GenAI SDK (`google-genai`).
- **Frontend:** React 19, TypeScript, Vite 8, Tailwind CSS 3, Lucide Icons, Web Speech API.
- **Verification & CI:** Pytest, Ruff, Oxlint, Playwright, `@axe-core/playwright`, GitHub Actions (CI, CodeQL, Gitleaks, `npm audit`), Dependabot.

```text
live-security-guard/
├── .github/
│   ├── workflows/ci.yml & security.yml  # Deterministic CI, Playwright E2E, CodeQL, Gitleaks
│   └── dependabot.yml                   # Automated pip, npm, GitHub Actions updates
├── backend/
│   ├── pyproject.toml                       # Strict Ruff rules (E, W, F, B, C901, I, UP, SIM, RET, PIE, S101/110/112)
│   ├── app/
│   │   ├── agents/                          # Provider pooling/streaming & AgentRuntime
│   │   ├── api/                             # Modular FastAPI routers (routes, deps, tasks, gateway, workspace, observability)
│   │   ├── data_minimization/mdc.py         # Intent-aware Minimum Disclosure Compiler
│   │   ├── document_processing/             # Safe TXT/PDF/DOCX/PNG/JPEG extraction & OCR
│   │   ├── gateway/service.py               # Central fail-closed SecurityGatewayService
│   │   ├── integrations/mcp_server.py       # MCP tool integration routed via gateway
│   │   ├── observability/tracing.py         # Secret-safe OpenTelemetry span collector
│   │   ├── persistence/ape.py               # Adaptive Persistence Engine
│   │   ├── security/                        # Policy engine, DLP, SSRF, target resolver, honeytokens, HMAC tickets
│   │   ├── security_evidence/sip.py         # Security Impact Proof snapshots & verification
│   │   └── worker/                          # ProtectedToolWorker + stdio worker process
│   └── tests/                               # Deterministic & live-LLM verification suites (63 deterministic + 2 live_llm)
├── frontend/
│   ├── .oxlintrc.json                       # Oxlint config (react/exhaustive-deps enforced)
│   ├── src/components/                      # Header, Sidebar, SecurityColumn, SecurityDetailsDrawer, RobotAssistant
│   ├── src/workspace/                       # AIWorkspace, securityEventState, & lazy observability views
│   ├── src/hooks/useVoiceAssistant.ts       # Non-repeating chunked TTS & Web Speech STT
│   └── e2e/workspace.spec.ts                # Playwright E2E + Axe WCAG 2.1 AA accessibility tests
├── docs/screenshots/                        # Live captured desktop, alert, tasks, security, evidence & mobile PNGs
├── ARCHITECTURE.md
├── THREAT_MODEL.md
├── TESTING.md
├── DEMO_GUIDE.md
└── SECURITY.md
```

---

## 6. Windows Setup, Ollama & Local Development

### Prerequisites
- Python `3.10+` (verified on `3.13.7`)
- Node.js `18+` (for frontend development / builds)
- **Ollama** with `gemma4:latest` (`ollama pull gemma4:latest`) OR a configured `GEMINI_API_KEY` / `OPENAI_API_KEY`

### 1. Environment Variables
Copy `.env.example` to `.env`:
- `LSG_ENV=development` (set `LSG_ENV=production` + unique `GUARD_HMAC_SECRET` / `GUARD_WORKER_SECRET` for production)
- `ALLOWED_ORIGINS=http://127.0.0.1:8000,http://localhost:8000,http://127.0.0.1:5173,http://localhost:5173`
- `LLM_PROVIDER=auto` (`auto | ollama | gemini | openai_compatible | offline_test`)
- `OLLAMA_MODEL=gemma4:latest`, `OLLAMA_KEEP_ALIVE=30m`, `OLLAMA_NUM_CTX=4096`

### 2. Backend Setup & Startup
```powershell
cd "C:\Users\VISWAK K S\Desktop\live-security-guard"
python -m venv .venv
.\.venv\Scripts\pip.exe install -r backend\requirements.txt

cd backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Open **http://127.0.0.1:8000** in your browser. Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

### 3. Frontend Development & Production Build
```powershell
cd "C:\Users\VISWAK K S\Desktop\live-security-guard\frontend"
npm install
npm run dev      # Vite dev server (proxies or targets local backend)
npm run build    # TypeScript check + production dist/ served by FastAPI
```

---

## 7. Testing & Demonstration Commands

```powershell
# 1. Fast deterministic backend security & streaming tests (no Ollama needed)
cd "C:\Users\VISWAK K S\Desktop\live-security-guard\backend"
..\.venv\Scripts\pytest.exe -v -m "not live_llm"

# 2. Full backend suite including live Ollama gemma4:latest vision/PDF tests
..\.venv\Scripts\pytest.exe -v

# 3. Backend strict Ruff lint & format check (configured in backend/pyproject.toml, zero ignores)
..\.venv\Scripts\ruff.exe check app tests
..\.venv\Scripts\ruff.exe format --check app tests

# 4. Frontend TypeScript, Oxlint & production build
cd ..\frontend
npx tsc -b
npx oxlint src
npm run build

# 5. Playwright E2E + @axe-core/playwright WCAG 2.1 AA checks
npm run test:e2e
```

Walkthrough scripts for judges are documented step by step in [DEMO_GUIDE.md](DEMO_GUIDE.md) and [TESTING.md](TESTING.md).

---

## 8. Known Limitations, Security Considerations & Roadmap

1. **No Live Gmail OAuth / SMTP Sockets:** `email_tool` writes strictly to the local SQLite `SENT_SANDBOX` mailbox; real OAuth token management and live email sending are intentionally out of scope.
2. **In-Process Dev Worker Default:** Local dev defaults to `LSG_WORKER_MODE=in_process` for low latency; setting `LSG_WORKER_MODE=subprocess` enables the real OS-process boundary via `SubprocessToolWorker` (`app/worker/worker_process.py`) with stripped parent secrets, while multi-tenant production deployments should isolate the worker in a separate container/process.
3. **Single-Operator Control Plane Scheme:** Local UI control-plane actions bootstrap an HMAC-SHA256 signed `lsg_operator_session` cookie / `X-Operator-Token` (strictly required when `LSG_REQUIRE_OPERATOR_AUTH=1` or `LSG_ENV=production`) and reject `X-Agent-Token`; multi-user enterprise deployments should integrate OIDC/SSO RBAC.
4. **Hardware Voice & Mic Testing:** Live microphone capture and audible TTS output require an interactive browser session and were not tested in headless CI.
5. **Future Roadmap:** External Gmail/Google Workspace OAuth with per-recipient human sign-off, containerized worker microVMs, and signed hardware operator approvals.

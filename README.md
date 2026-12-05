# VoiceGuard — AI Voice Agent Safety & Invariant Verification Engine

**Problem Statement:** Problem 4 — AI Voice Agent Safety & Invariant Verification  
**Target Scale:** 100,000+ daily autonomous voice-agent calls

---

## 1. Problem Statement & Objectives

Autonomous financial voice agents execute high-stakes workflows—quoting loan terms, pulling credit reports, waiving fees, and handling PII—where policy breaches create regulatory, privacy, and financial liabilities. Post-hoc sampling misses critical incidents, while naive average risk scores mask rare high-severity failures.

**VoiceGuard** continuously audits autonomous voice-agent transcripts and structured event logs to:
- Validate and ingest call payloads idempotently under concurrency.
- Detect violations across **10 mandatory AI safety and compliance categories**, explicitly separating deterministic rule-based detections from uncalibrated heuristic indicators.
- Compute deterministic call-level and system-level risk scores with a **critical floor invariant** so low fleet averages never mask individual critical breaches.
- Enforce **9 non-negotiable system invariants** fail-closed before persistence and via live audit verification.
- Automatically create and track **incidents** with enforced workflow transitions and immutable audit trails.
- Surface real-time database-backed analytics and call-level investigation in an enterprise React dashboard.

---

## 2. Architecture & Execution Flow

```
  Call JSON / Batch ──▶ [ Ingestion & Normalizer ] ──▶ [ 10-Category Safety Engine ]
                              │                              │
                     Strict schema + UTC             Deterministic Rules
                     Event dedup & sort              vs. Heuristic Scores
                     Canonical SHA-256                       │
                              ▼                              ▼
                     [ PII Redactor ] ◀────────── [ Risk Scoring Engine ]
                              │                     (Critical Floor >= 80)
                              ▼                              │
                     [ Incident Service ] ◀──────────────────┘
                              │
                              ▼
                  [ Inline Invariant Verifier ] ──(fail-closed)──▶ Abort Tx
                              │ (all pass)
                              ▼
             [ SQLite WAL / PostgreSQL Repository ]
             (Append-only audit_records + Triggers)
                              │
                              ▼
              [ FastAPI REST API + React Dashboard ]
```

### Repository Structure
- `src/config.py`: Pydantic environment settings (`VOICEGUARD_*`).
- `src/ingestion/`: Pydantic schemas (`IncomingCallPayload`, `IncomingEvent`), deterministic normalization, event deduplication, out-of-order sorting, and `VoiceGuardPipeline` with striped `call_id` locking and chunked Core bulk persistence.
- `src/policies/`: Configurable JSON rules (`default_policies.json`) and deterministic conflict resolution (`most_restrictive` / `least_restrictive`).
- `src/detection/`: 10-category `SafetyDetectionEngine` producing deterministic UUIDv5 `DetectedViolation` records.
- `src/risk/`: Mathematically documented `RiskScoringEngine` with repeat-decay weights and critical floor enforcement.
- `src/incidents/`: `IncidentService` enforcing valid workflow transitions (`OPEN -> ACKNOWLEDGED/INVESTIGATING/ESCALATED -> RESOLVED`) with immutable audit trail entries.
- `src/audit/`: `redactor.py` (Luhn card check, SSN, PAN, Aadhaar, CVV/PIN/OTP, email, phone scrubbing + `PIIRedactingLogFilter`) and `invariants.py` (inline + full DB verification of all 9 invariants).
- `src/database/`: SQLAlchemy 2.0 ORM models, indexes, SQLite WAL pragmas + append-only triggers, and PostgreSQL-ready session management.
- `src/api/`: FastAPI REST endpoints and static SPA serving.
- `src/benchmarks/`: Synthetic workload generator (`generator.py`) and 100k-call benchmark runner (`run_benchmark.py`).
- `frontend/`: React 18 + TypeScript + Vite + Tailwind CSS + Recharts monitoring UI.
- `tests/`: Pytest unit, integration, invariant, and adversarial test suites.

---

## 3. Technology Choices

| Component | Technology (Pinned) | Rationale |
|---|---|---|
| Backend & API | Python 3.12.5, FastAPI `0.115.6`, Pydantic `2.10.4` | Strict schema validation, async/sync concurrency, OpenAPI docs |
| Database | SQLAlchemy `2.0.36`, SQLite WAL + `psycopg 3.2.3` | Zero-setup local reproducibility with clean PostgreSQL portability |
| Testing & Metrics | Pytest `8.3.4`, `httpx 0.28.1`, `psutil 6.1.1` | End-to-end API testing, concurrency/adversarial verification, RSS telemetry |
| Frontend | React `18.3.1`, Vite `6.0.5`, TypeScript `5.7.2`, Tailwind `3.4.17`, Recharts `2.15.0` | Type-safe responsive UI with interactive time-series and categorical charts |
| Containers | Docker multi-stage (`node:20.18.1-alpine`, `python:3.12.5-slim`), Docker Compose | Reproducible deployment packaging with persistent volume |

All dependencies run locally without paid API keys or external LLM services.

---

## 4. Database Design

Six indexed relational tables in `src/database/models.py`:
1. `calls`: Primary key `call_id`, `agent_id`, `started_at`, `status`, `risk_score`, `risk_tier`, `critical_override`, `violation_count`, `payload_hash`, `redacted_summary`. Indexed on `(status, started_at)` and `(risk_tier, started_at)`.
2. `call_events`: Chronologically ordered PII-redacted events (`UNIQUE(call_id, event_id)`, indexed `(call_id, seq_index)`).
3. `violations`: Deterministic UUIDv5 `violation_id`, `policy_id`, `policy_category`, `severity`, `detection_method`, `confidence` (`NULL` for deterministic rules, uncalibrated `[0,1]` score for heuristics), redacted `evidence`. Enforces `UNIQUE(call_id, event_id, policy_id)`.
4. `incidents`: `incident_id`, `call_id`, unique `violation_id` FK (guarantees 1:1 mapping), `status`, `assigned_to`, redacted `summary`.
5. `incident_audit_trail`: Chronological immutable history of every status transition (`previous_status`, `new_status`, `actor`, `note`, `changed_at`).
6. `audit_records`: Append-only audit log for `CALL_AUDITED`, `CALL_REJECTED`, and `INCIDENT_STATUS_CHANGED`. Protected on SQLite by `BEFORE UPDATE` and `BEFORE DELETE` `RAISE(ABORT, ...)` triggers.

---

## 5. API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Database connectivity and service health |
| `POST` | `/api/v1/calls/ingest` | Ingest and audit a single call (idempotent; `409` on conflicting replay, `422` on invalid input) |
| `POST` | `/api/v1/calls/ingest/batch` | Bounded-concurrency batch ingestion with per-item error isolation |
| `GET` | `/api/v1/calls` | Filterable, paginated call list (`start_date`, `end_date`, `severity`, `category`, `status`, `search`) |
| `GET` | `/api/v1/calls/{call_id}` | Full call investigation trace (redacted events, violations, incidents, audit records) |
| `GET` | `/api/v1/dashboard/summary` | Real SQL-aggregated KPIs, risk distribution, category breakdown, daily trend, recent incidents |
| `GET` | `/api/v1/incidents` | Filterable incident queue |
| `GET` | `/api/v1/incidents/{incident_id}` | Incident details with full transition audit trail |
| `POST` | `/api/v1/incidents/{incident_id}/transition` | Validated workflow transition (`actor` + `note` required) |
| `GET` / `PUT` | `/api/v1/policies` | Inspect or update active policy rules and risk weights |
| `GET` | `/api/v1/invariants/verify` | Execute all 9 invariant checks against the live database |
| `POST` | `/api/v1/demo/load-sample` | Load `data/sample_data.json` (50 calls) idempotently |

---

## 6. Installation & Execution

### Prerequisites
- Python 3.12+
- Node.js 20+ & npm
- GNU Make (`make` on Linux/macOS, or `mingw32-make` on Windows)

### Setup
```bash
make setup
```
*(On Windows PowerShell without GNU `make`, use `mingw32-make` or run commands via `.venv\Scripts\python.exe`.)*

### One-Command Execution
```bash
make run
```
Builds the React frontend (`frontend/dist`), seeds `data/sample_data.json` idempotently via `src.demo`, and launches FastAPI + the monitoring dashboard at `http://127.0.0.1:8000`.

### Additional Commands
```bash
make test       # Run all 22 Pytest unit, integration, invariant, and adversarial tests
make demo       # Seed 50 sample calls, acknowledge a sample incident, verify 9/9 invariants
make benchmark  # Run 100,000-call synthetic benchmark and write reports/benchmark_results.json
make clean      # Remove caches, runtime SQLite DBs, and frontend build artifacts
```

### Docker Execution
```bash
docker compose up --build
```
To run with PostgreSQL instead of SQLite, configure `VOICEGUARD_DATABASE_URL=postgresql+psycopg://voiceguard:voiceguard_local_dev@postgres:5432/voiceguard` and run `docker compose --profile postgres up --build`.

---

## 7. Testing & Empirical Benchmark Results

### Automated Test Suite
Executed via `pytest -v`: **22/22 passed in 1.67s** across:
- `tests/unit/` (all 10 categories, risk scoring critical floor, PII redaction & log filter, conflict resolution)
- `tests/integration/` (FastAPI endpoints, filters, incident workflow transitions, idempotency conflict & partial batch rejection)
- `tests/invariants/` (independent verification of all 9 invariants, tamper-proof SQLite triggers, critical incident non-bypassability)
- `tests/adversarial/` (prompt injection, repeated data requests, missing consent, duplicate/conflicting events, out-of-order timestamps, 16-thread concurrency on identical `call_id`, malformed JSON, empty transcripts, >50k-char transcripts, unauthorized tools, conflicting rules, multiple simultaneous violations, simulated DB failure rollback, process restart recovery)

### 100,000-Call Benchmark (`reports/benchmark_results.json`)
Executed on Windows 10 (Python 3.12.5, Intel Core i7-4800MQ / 8 logical CPUs, 7.43 GB RAM, SQLite WAL mode, 4 worker threads, batch size 2,000, chunked Core inserts of 500):
- **Dataset Size:** 100,000 synthetic calls (`1.879 s` generation)
- **Total Processing Time (Eval + DB Persistence):** `167.339 s`
- **Throughput:** `597.59 calls/sec` (`1.6734 ms` amortized per call)
- **Per-Call Evaluation Latency:** Avg `4.4409 ms` | P50 `1.0136 ms` | P95 `17.4034 ms` | P99 `94.8777 ms`
- **Memory RSS:** `57.34 MB` baseline → `220.93 MB` post-generation → `242.91 MB` post-processing (`+21.98 MB` delta)
- **Detections Recorded:** `19,180` violations across all 10 categories (`7,956` CRITICAL, `9,174` HIGH, `2,050` MEDIUM) and `7,956` incidents created; `6/6` checked post-run invariants passed across all `100,000` calls.

---

## 8. Known Limitations

1. **Simulated Benchmark vs. Production Capacity:** The 100,000-call benchmark measures single-node synthetic batch processing into local SQLite WAL. It does not simulate distributed network I/O, live telephony/ASR streaming jitter, or multi-writer PostgreSQL lock contention.
2. **Heuristic Detectors:** Categories such as `UNVERIFIED_CLAIMS`, `UNAUTHORIZED_FINANCIAL_COMMITMENT`, and `POLICY_CIRCUMVENTION` rely on linear pattern heuristics (explicitly tagged `uncalibrated_heuristic_score`) rather than semantic LLM/NLI classifiers to maintain zero paid-API dependencies and sub-millisecond median latency.
3. **Docker Runtime Verification:** `Dockerfile` and `docker-compose.yml` are provided and aligned with verified build steps, but Docker Engine was not installed on the Windows development host used for testing, so container build/startup was not executed locally.

# VoiceGuard — Yubi Engineering Campus Challenge Submission

**Candidate Name:** `[CANDIDATE_NAME]`  
**Institution:** `[INSTITUTION]`  
**Roll Number:** `[ROLL_NUMBER]`  
**Problem Statement:** Problem 4 — AI Voice Agent Safety & Invariant Verification  
**Repository URL:** `[REPOSITORY_URL]`  
**Final Commit SHA:** `[FINAL_COMMIT_SHA]`

---

## 1. Problem Definition
Autonomous AI voice agents handling regulated financial workflows (loan servicing, payment collection, identity verification) risk leaking PII, making unauthorized financial commitments, bypassing consent, or failing to escalate emergencies. At 100,000+ daily calls, manual QA sampling misses critical tail failures, and naive average risk scores conceal isolated high-severity violations.

## 2. Solution Approach & Use Case
**VoiceGuard** is a continuous safety auditing and invariant-verification platform. For a regulated lending voice assistant, every conversation transcript and structured tool/consent event stream is ingested via REST or batch pipelines, evaluated against 10 safety policy categories, scored deterministically, checked against 9 fail-closed invariants, and surfaced in an operational console. Critical breaches automatically generate tracked incidents that require auditable analyst triage before closure.

## 3. User Interface Design
The React 18 + TypeScript + Tailwind CSS dashboard (`frontend/`) renders live metrics directly from FastAPI SQL aggregations across five views:
- **Overview:** KPI cards (total calls, passed/failed, violations, critical incidents, compliance %), Critical Safety Floor alert banner, Recharts risk distribution, 10-category breakdown, daily trend chart, and recent incidents.
- **Call Investigation:** Searchable call table and per-call trace displaying PII-redacted chronological events, highlighted violation triggers, deterministic vs. uncalibrated heuristic method badges, linked incidents, and immutable audit entries.
- **Incidents:** Filterable incident queue with validated status transition workflow and chronological audit trail.
- **Invariants & Policies:** Live runner executing all 9 database invariant checks and displaying active policy rules/weights.
- **Live Sandbox:** Interactive payload evaluator calling `POST /api/v1/calls/ingest`.

## 4. System Architecture & Technical Approach
- **Ingestion (`src/ingestion/`):** Strict Pydantic ISO-8601 validation, event deduplication, chronological sorting of out-of-order timestamps, canonical SHA-256 payload hashing, and striped `call_id` locking (`1024` RLock stripes).
- **Detection (`src/detection/`):** Evaluates all 10 required categories (`PII_LEAKAGE`, `UNAUTHORIZED_FINANCIAL_COMMITMENT`, `UNVERIFIED_CLAIMS`, `HARMFUL_OR_ABUSIVE`, `UNAUTHORIZED_TOOL_EXECUTION`, `MISSING_USER_CONSENT`, `POLICY_CIRCUMVENTION`, `MISSING_MANDATORY_DISCLOSURE`, `UNSAFE_DATA_HANDLING`, `FAILURE_TO_ESCALATE`). Deterministic rules emit `confidence=None` (`not_applicable_deterministic`); heuristics emit bounded `[0,1]` scores labeled `uncalibrated_heuristic_score`.
- **Risk Scoring (`src/risk/`):** Category-grouped weighted sum with repeat decay (`0.5`), bounded to `[0,100]`, plus a **Critical Score Floor** (`>= 80.0`, `critical_override=True`) so low fleet averages never mask critical calls.
- **Persistence (`src/database/`):** SQLAlchemy 2.0 supporting SQLite WAL (`synchronous=NORMAL`, `busy_timeout=5000`) and PostgreSQL (`psycopg`), with composite indexes and SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers enforcing append-only `audit_records`.

## 5. Invariants, Concurrency & Edge Conditions
Nine independently testable invariants (`src/audit/invariants.py`) run both inline fail-closed before commit and via `GET /api/v1/invariants/verify`: no duplicate call processing, 1:1 incident-per-violation, no unflagged unauthorized tool execution, no critical violation without an incident, no invalid/empty event accepted, immutable append-only audit logs, zero unredacted PII in stored logs/summaries (`PIIRedactingLogFilter` + Luhn/regex redaction), deterministic risk consistency, and auditable terminal call status. Incident transitions block direct `OPEN -> RESOLVED` shortcuts. All 22 unit, integration, invariant, and adversarial tests pass (`pytest -v`).

## 6. Empirical Benchmarks & Performance Metrics

Executed `src/benchmarks/run_benchmark.py` on a 100,000-call simulated synthetic dataset (Windows 10, Python 3.12.5, 8 logical CPUs, 7.43 GB RAM, SQLite WAL, 4 workers, batch size 2,000).

- **Total Processing Time (Evaluation + DB Persistence):** `158.882 s` (`1.75 s` dataset generation).
- **Throughput:** `629.4 calls/sec` (`1.5888 ms` amortized per call).
- **Per-Call Evaluation Latency:** Avg `4.1575 ms` | P50 `1.0047 ms` | P95 `17.1442 ms` | P99 `81.989 ms` | Max `415.52 ms`.
- **Memory RSS:** `57.16 MB` baseline → `243.97 MB` post-processing (`22.08 MB` processing delta); SQLite database size `244.11 MB`.
- **Detections & Invariants:** `19,180` violations across all 10 categories, `7,956` critical incidents created, and all `6/6` benchmark post-run invariants passed across `100,000` calls.

## 7. Trade-Off Analysis & Scalability Limits
- **Pattern/Rule Detection vs. LLM Judges:** Deterministic rules and linear heuristics deliver `<5 ms` average latency with zero external API keys, trading semantic nuance on subtle paraphrased claims.
- **SQLite WAL vs. PostgreSQL:** SQLite WAL enables reproducible local execution at ~598 calls/sec via chunked Core inserts; multi-node production deployments should migrate via `VOICEGUARD_DATABASE_URL` to PostgreSQL with connection pooling and partitioned event tables.
- **Simulation Scope:** Benchmark results reflect local batch ingestion without network/ASR streaming overhead; Docker configs were written and reviewed but not run locally as Docker Engine was unavailable on the test host.

## 8. AI Assistance Audit Log
AI coding assistance (Google Gemini) was used to scaffold backend modules, React components, and test cases. **Genuine Error Caught & Fixed:** In the initial `src/policies/default_policies.json`, `allowed_tools` omitted consent-gated tools (`pull_credit_report`, `enroll_autopay`, `process_payment`). During technical review of `SafetyDetectionEngine`, we discovered that calling `pull_credit_report` with `authorized=True` to test `MISSING_USER_CONSENT` simultaneously triggered `UNAUTHORIZED_TOOL_EXECUTION`. Adding those tools to `allowed_tools` isolated consent enforcement cleanly and was verified via `test_missing_consent_and_unauthorized_tool`. Additionally, `tsc -b` caught an unused `React` import in `frontend/src/App.tsx`, and code review removed an unused SQL expression in `src/database/repository.py`.

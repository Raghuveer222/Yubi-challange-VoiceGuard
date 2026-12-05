# VoiceGuard — Yubi Engineering Campus Challenge Submission

**Candidate Name:** Raghuveer Singh Panwar  
**Institution:** VIT Bhopal University  
**Roll Number:** 23BCE10023  
**Problem Statement:** Problem 4 — AI Voice Agent Safety & Invariant Verification  
**Repository URL:** https://github.com/Raghuveer222/Yubi-challange-VoiceGuard  
**Final Commit SHA:** Refer to the latest commit in the GitHub repository (reported separately).

## 1. Problem Definition

AI voice agents handling regulated financial workflows risk leaking PII, making unauthorized commitments, bypassing consent, or failing to escalate emergencies. At 100,000+ calls, manual QA sampling can miss critical failures, while average risk scores can hide individual high-severity incidents.

## 2. Solution Approach

VoiceGuard is a continuous safety auditing and invariant-verification platform. It ingests conversation transcripts and structured events through REST and batch pipelines, evaluates 10 safety categories, calculates risk scores, verifies 9 safety invariants, and generates incidents for critical violations. Analysts can investigate incidents through an operational dashboard.

## 3. User Interface

The React, TypeScript and Tailwind dashboard provides five views:

- **Overview:** Call metrics, compliance percentage, critical safety alerts, risk distribution and trends.
- **Call Investigation:** Searchable call records, chronological events, redacted PII, violations and audit history.
- **Incidents:** Filterable incident queue and validated status transitions.
- **Invariants & Policies:** Execution results for all 9 invariants and active policy rules.
- **Live Sandbox:** Interactive API-based safety evaluation.

## 4. System Architecture

- **Backend:** Python, FastAPI and Pydantic for validated ingestion and REST APIs.
- **Ingestion:** Event deduplication, timestamp ordering, SHA-256 payload hashing and striped call-level locking.
- **Detection:** Ten safety categories covering PII leakage, unauthorized financial commitments, consent violations, unsafe data handling and other policy breaches.
- **Risk Engine:** Weighted category scoring, repeat decay and a critical score floor of 80.
- **Persistence:** SQLAlchemy with SQLite WAL support and PostgreSQL compatibility.
- **Audit:** Append-only audit records, PII redaction and invariant verification.

## 5. Invariants and Testing

Nine independently testable invariants enforce duplicate prevention, incident consistency, critical-violation handling, valid event ingestion, immutable audit records, PII redaction, deterministic risk consistency and auditable final call status.

**Automated tests:** 22 passed.  
**Live API invariant verification:** 9/9 passed.  
**Benchmark post-run invariant checks:** 6/6 passed.

## 6. Empirical Benchmark

A simulated synthetic workload of 100,000 calls was executed on Windows 10 using Python 3.12.5, 8 logical CPUs, 7.43 GB RAM, SQLite WAL and 4 workers.

- Dataset generation: 1.75 seconds.
- Total processing time: 158.882 seconds.
- Throughput: 629.4 calls/second.
- Amortized processing time: 1.5888 ms/call.
- Evaluation latency: Average 4.1575 ms; P50 1.0047 ms; P95 17.1442 ms; P99 81.989 ms.
- Memory RSS: 57.16 MB baseline to 243.97 MB after processing.
- Processing memory increase: 22.08 MB.
- SQLite database size: 244.11 MB.
- Violations detected: 19,180.
- Critical incidents created: 7,956.

These are local synthetic benchmark results, not production or distributed-system capacity claims.

## 7. Trade-offs and Limitations

Rule-based detection provides predictable, low-latency evaluation without external AI API dependencies, but may miss subtle semantic violations. SQLite WAL supports reproducible local testing; PostgreSQL is more suitable for multi-node production deployments. The benchmark excludes external ASR, telephony and network overhead. Docker configuration was prepared but not runtime-tested because Docker Engine was unavailable.

## 8. AI Assistance Audit Log

Google Gemini assisted with scaffolding backend modules, frontend components and tests. During review, an issue involving consent-gated tools in `allowed_tools` was identified and corrected to separate consent violations from unauthorized tool execution. The fix was verified through automated tests. TypeScript compilation also identified an unused React import, which was removed. An unused SQL expression was removed during code review.
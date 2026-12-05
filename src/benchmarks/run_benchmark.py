"""100,000-call synthetic benchmark runner for VoiceGuard."""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import psutil
from sqlalchemy import func, select

from src.audit.invariants import InvariantVerifier
from src.benchmarks.generator import generate_dataset
from src.database.models import CallRecord, IncidentRecord, ViolationRecord
from src.database.session import DatabaseManager
from src.ingestion.pipeline import VoiceGuardPipeline
from src.policies.config import load_policy_config


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return sorted_vals[lo]
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def run_benchmark(
    *,
    num_calls: int = 100_000,
    batch_size: int = 2000,
    workers: int = 4,
    seed: int = 42,
    output_path: Path = Path("reports/benchmark_results.json"),
) -> Dict[str, Any]:
    """Execute synthetic workload benchmark and persist measured metrics."""
    process = psutil.Process(os.getpid())
    mem_before_mb = process.memory_info().rss / (1024 * 1024)

    t_gen_start = time.perf_counter()
    dataset = generate_dataset(count=num_calls, seed=seed)
    gen_seconds = time.perf_counter() - t_gen_start
    mem_after_gen_mb = process.memory_info().rss / (1024 * 1024)

    with tempfile.TemporaryDirectory(prefix="voiceguard_bench_") as tmpdir:
        db_file = Path(tmpdir) / "benchmark.db"
        db_url = f"sqlite:///{db_file.as_posix()}"
        db_manager = DatabaseManager(db_url)
        policy_config = load_policy_config()
        pipeline = VoiceGuardPipeline(db_manager, policy_config)

        all_latencies_ms: List[float] = []
        total_accepted = 0
        total_rejected = 0

        t_proc_start = time.perf_counter()
        for start in range(0, num_calls, batch_size):
            chunk = dataset[start : start + batch_size]
            res = pipeline.ingest_batch_bulk(
                chunk, chunk_size=500, max_workers=workers
            )
            total_accepted += res["accepted"]
            total_rejected += res["rejected"]
            all_latencies_ms.extend(res["eval_latencies_ms"])
        proc_seconds = time.perf_counter() - t_proc_start

        mem_after_proc_mb = process.memory_info().rss / (1024 * 1024)

        with db_manager.session() as db:
            cat_rows = db.execute(
                select(ViolationRecord.policy_category, func.count(ViolationRecord.violation_id))
                .group_by(ViolationRecord.policy_category)
            ).all()
            sev_rows = db.execute(
                select(ViolationRecord.severity, func.count(ViolationRecord.violation_id))
                .group_by(ViolationRecord.severity)
            ).all()
            status_rows = db.execute(
                select(CallRecord.status, func.count(CallRecord.call_id))
                .group_by(CallRecord.status)
            ).all()
            incident_count = db.execute(select(func.count(IncidentRecord.incident_id))).scalar_one()

            verifier = InvariantVerifier(policy_config)
            invariant_checks = [
                verifier.check_no_duplicate_call_processing(db),
                verifier.check_no_duplicate_incident_per_violation(db),
                verifier.check_no_critical_violation_without_incident(db),
                verifier.check_no_invalid_event_accepted(db),
                verifier.check_no_audit_record_silently_overwritten(db),
                verifier.check_every_processed_call_has_auditable_final_status(db),
            ]

        db_size_mb = db_file.stat().st_size / (1024 * 1024) if db_file.exists() else 0.0
        db_manager.dispose()

    sorted_lat = sorted(all_latencies_ms)
    avg_lat_ms = sum(sorted_lat) / len(sorted_lat) if sorted_lat else 0.0
    p50_ms = _percentile(sorted_lat, 50.0)
    p95_ms = _percentile(sorted_lat, 95.0)
    p99_ms = _percentile(sorted_lat, 99.0)
    throughput_cps = total_accepted / proc_seconds if proc_seconds > 0 else 0.0
    amortized_ms = (proc_seconds * 1000.0) / total_accepted if total_accepted > 0 else 0.0

    report: Dict[str, Any] = {
        "benchmark_type": "simulated_synthetic_workload",
        "disclaimer": (
            "Measured on a simulated synthetic workload in local SQLite WAL mode. "
            "Demonstrates single-node engine throughput rather than distributed production capacity "
            "with external ASR/telephony network I/O or multi-tenant PostgreSQL contention."
        ),
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "os": platform.platform(),
            "python_version": platform.python_version(),
            "processor": platform.processor() or platform.machine(),
            "logical_cpus": os.cpu_count(),
            "total_ram_gb": round(psutil.virtual_memory().total / (1024 ** 3), 2),
            "storage_engine": "SQLite (WAL mode, synchronous=NORMAL, chunked Core inserts)",
        },
        "parameters": {
            "dataset_size_calls": num_calls,
            "batch_size": batch_size,
            "workers": workers,
            "random_seed": seed,
        },
        "results": {
            "dataset_generation_seconds": round(gen_seconds, 3),
            "total_processing_seconds": round(proc_seconds, 3),
            "calls_accepted": total_accepted,
            "calls_rejected": total_rejected,
            "throughput_calls_per_second": round(throughput_cps, 2),
            "end_to_end_amortized_ms_per_call": round(amortized_ms, 4),
            "eval_latency_ms": {
                "avg": round(avg_lat_ms, 4),
                "p50": round(p50_ms, 4),
                "p95": round(p95_ms, 4),
                "p99": round(p99_ms, 4),
                "max": round(sorted_lat[-1], 4) if sorted_lat else 0.0,
            },
            "memory_rss_mb": {
                "before_mb": round(mem_before_mb, 2),
                "after_dataset_gen_mb": round(mem_after_gen_mb, 2),
                "after_processing_mb": round(mem_after_proc_mb, 2),
                "processing_delta_mb": round(mem_after_proc_mb - mem_after_gen_mb, 2),
            },
            "sqlite_database_size_mb": round(db_size_mb, 2),
            "call_status_counts": {str(k): int(v) for k, v in status_rows},
            "detection_counts_by_category": {
                str(k): int(v) for k, v in sorted(cat_rows, key=lambda kv: (-kv[1], kv[0]))
            },
            "detection_counts_by_severity": {str(k): int(v) for k, v in sev_rows},
            "incidents_created": int(incident_count),
            "invariants_verified": {
                c.name: {"passed": c.passed, "checked_count": c.checked_count}
                for c in invariant_checks
            },
        },
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run VoiceGuard 100k-call benchmark.")
    parser.add_argument("--calls", type=int, default=100_000)
    parser.add_argument("--batch-size", type=int, default=2000)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", type=Path, default=Path("reports/benchmark_results.json"))
    args = parser.parse_args()

    result = run_benchmark(
        num_calls=args.calls,
        batch_size=args.batch_size,
        workers=args.workers,
        seed=args.seed,
        output_path=args.output,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

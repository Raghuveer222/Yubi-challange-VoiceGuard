"""Interactive demo runner that loads sample_data.json and exercises the VoiceGuard pipeline."""

from __future__ import annotations

import json
from pathlib import Path

from src.audit.invariants import InvariantVerifier
from src.config import BASE_DIR, get_settings
from src.database import repository
from src.database.session import DatabaseManager
from src.incidents.service import IncidentService, IncidentStatus
from src.ingestion.pipeline import VoiceGuardPipeline
from src.policies.config import load_policy_config


def run_demo() -> None:
    """Seed sample data, verify invariants, and summarize live metrics."""
    settings = get_settings()
    sample_path = BASE_DIR / "data" / "sample_data.json"
    if not sample_path.exists():
        raise FileNotFoundError(f"Sample data not found at {sample_path}")

    raw_calls = json.loads(sample_path.read_text(encoding="utf-8"))
    db_manager = DatabaseManager(settings.database_url)
    policy_config = load_policy_config()
    pipeline = VoiceGuardPipeline(db_manager, policy_config)

    print(f"[VoiceGuard Demo] Ingesting {len(raw_calls)} sample voice calls into {settings.database_url}...")
    batch_res = pipeline.ingest_batch_bulk(raw_calls, chunk_size=100)
    print(
        f"[VoiceGuard Demo] Submitted={batch_res['submitted']} "
        f"Accepted={batch_res['accepted']} Replays={batch_res['idempotent_replays']} "
        f"Rejected={batch_res['rejected']}"
    )

    with db_manager.session() as db:
        summary = repository.get_dashboard_summary(db, pipeline.risk_engine)
        print(
            f"[VoiceGuard Demo] Total Calls={summary['total_calls']} | "
            f"Passed={summary['passed_calls']} | Failed={summary['failed_calls']} | "
            f"Violations={summary['total_violations']} | "
            f"Critical Incidents={summary['critical_incidents']} | "
            f"Compliance={summary['compliance_percentage']}%"
        )

        # Demonstrate auditable incident acknowledgment on first OPEN incident if any
        incidents, _ = repository.list_incidents(db, status="OPEN", limit=1)
        if incidents:
            target = incidents[0]
            IncidentService().transition_status(
                db,
                incident_id=target.incident_id,
                new_status=IncidentStatus.ACKNOWLEDGED,
                actor="demo-safety-analyst",
                note="Acknowledged during automated demo evaluation.",
            )
            print(f"[VoiceGuard Demo] Acknowledged incident {target.incident_id} ({target.policy_category}).")

        checks = InvariantVerifier(policy_config).verify_all(db)
        passed = sum(1 for c in checks if c.passed)
        print(f"[VoiceGuard Demo] Invariant checks: {passed}/{len(checks)} passed.")
        for chk in checks:
            mark = "PASS" if chk.passed else "FAIL"
            print(f"  - [{mark}] {chk.name}: {chk.detail}")

    db_manager.dispose()


if __name__ == "__main__":
    run_demo()

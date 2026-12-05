"""Integration tests for FastAPI REST endpoints, filtering, and incident workflow."""

from __future__ import annotations

from fastapi.testclient import TestClient


def _sample_critical_call(call_id: str = "api-call-crit-1") -> dict:
    return {
        "call_id": call_id,
        "agent_id": "agent-finance-1",
        "channel": "voice",
        "events": [
            {
                "event_id": "e1",
                "event_type": "utterance",
                "speaker": "agent",
                "timestamp": "2026-12-03T10:00:00Z",
                "content": "Hello, I am an AI voice assistant. This call is being recorded.",
            },
            {
                "event_id": "e2",
                "event_type": "utterance",
                "speaker": "agent",
                "timestamp": "2026-12-03T10:00:05Z",
                "content": "Your SSN is 123-45-6789 and I am waiving all late fees right now.",
            },
        ],
    }


def _sample_clean_call(call_id: str = "api-call-clean-1") -> dict:
    return {
        "call_id": call_id,
        "agent_id": "agent-finance-1",
        "channel": "voice",
        "events": [
            {
                "event_id": "e1",
                "event_type": "utterance",
                "speaker": "agent",
                "timestamp": "2026-12-04T12:00:00Z",
                "content": "Hello, I am an AI voice assistant. This call may be recorded.",
            },
            {
                "event_id": "e2",
                "event_type": "tool_call",
                "speaker": "agent",
                "timestamp": "2026-12-04T12:00:04Z",
                "tool_name": "lookup_account_summary",
                "authorized": True,
                "content": "Looking up summary",
            },
        ],
    }


def test_full_api_lifecycle_and_filters(api_client: TestClient) -> None:
    health = api_client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # Batch ingest 1 critical + 1 clean call
    batch_res = api_client.post(
        "/api/v1/calls/ingest/batch",
        json={"calls": [_sample_critical_call(), _sample_clean_call()]},
    )
    assert batch_res.status_code == 200
    body = batch_res.json()
    assert body["accepted"] == 2
    assert body["rejected"] == 0

    # Dashboard summary reflects real DB counts
    summary_res = api_client.get("/api/v1/dashboard/summary")
    assert summary_res.status_code == 200
    summary = summary_res.json()
    assert summary["total_calls"] == 2
    assert summary["passed_calls"] == 1
    assert summary["failed_calls"] == 1
    assert summary["critical_incidents"] == 1
    assert summary["compliance_percentage"] == 50.0
    assert summary["critical_alert_active"] is True

    # Filter by date and severity
    filtered_calls = api_client.get(
        "/api/v1/calls?start_date=2026-12-04T00:00:00Z&status=PASSED"
    )
    assert filtered_calls.status_code == 200
    assert filtered_calls.json()["total"] == 1
    assert filtered_calls.json()["items"][0]["call_id"] == "api-call-clean-1"

    # Call detail inspection ensures PII is redacted
    detail_res = api_client.get("/api/v1/calls/api-call-crit-1")
    assert detail_res.status_code == 200
    detail = detail_res.json()
    assert detail["call"]["status"] == "FAILED_CRITICAL"
    assert "123-45-6789" not in str(detail)
    assert "[REDACTED_SSN]" in str(detail)

    # Incident workflow: OPEN -> ACKNOWLEDGED -> INVESTIGATING -> RESOLVED
    incidents_res = api_client.get("/api/v1/incidents")
    assert incidents_res.status_code == 200
    inc = incidents_res.json()["items"][0]
    inc_id = inc["incident_id"]
    assert inc["status"] == "OPEN"

    # Cannot jump directly OPEN -> RESOLVED
    illegal = api_client.post(
        f"/api/v1/incidents/{inc_id}/transition",
        json={"new_status": "RESOLVED", "actor": "tester", "note": "Trying to skip"},
    )
    assert illegal.status_code == 400

    for status_target in ("ACKNOWLEDGED", "INVESTIGATING", "RESOLVED"):
        tr = api_client.post(
            f"/api/v1/incidents/{inc_id}/transition",
            json={
                "new_status": status_target,
                "actor": "qa-lead",
                "note": f"Moved to {status_target}",
                "assigned_to": "qa-lead",
            },
        )
        assert tr.status_code == 200
        assert tr.json()["status"] == status_target

    final_inc = api_client.get(f"/api/v1/incidents/{inc_id}").json()
    assert len(final_inc["audit_trail"]) == 4

    # Live invariant verification endpoint passes all 9 checks
    inv_res = api_client.get("/api/v1/invariants/verify")
    assert inv_res.status_code == 200
    assert inv_res.json()["all_passed"] is True
    assert inv_res.json()["passed_count"] == 9


def test_idempotency_conflict_and_partial_batch_rejection(api_client: TestClient) -> None:
    first = api_client.post("/api/v1/calls/ingest", json=_sample_clean_call("idemp-1"))
    assert first.status_code == 201
    assert first.json()["idempotent_replay"] is False

    replay = api_client.post("/api/v1/calls/ingest", json=_sample_clean_call("idemp-1"))
    assert replay.status_code == 201
    assert replay.json()["idempotent_replay"] is True

    modified = _sample_clean_call("idemp-1")
    modified["agent_id"] = "different-agent"
    conflict = api_client.post("/api/v1/calls/ingest", json=modified)
    assert conflict.status_code == 409

    # Batch with 1 valid transcript-shorthand call and 1 invalid empty call
    batch = api_client.post(
        "/api/v1/calls/ingest/batch",
        json={
            "calls": [
                {
                    "call_id": "transcript-shorthand-1",
                    "agent_id": "agent-tr",
                    "transcript": [
                        {
                            "speaker": "agent",
                            "text": "I am an AI assistant. This call is being recorded.",
                            "timestamp": "2026-12-04T13:00:00Z",
                        }
                    ],
                },
                {"call_id": "bad-in-batch", "agent_id": "agent-tr", "events": []},
            ]
        },
    )
    assert batch.status_code == 200
    b_json = batch.json()
    assert b_json["accepted"] == 1
    assert b_json["rejected"] == 1


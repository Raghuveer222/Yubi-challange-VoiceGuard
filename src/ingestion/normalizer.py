"""Deterministic event normalization, deduplication, and payload hashing."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List

from src.audit.redactor import redact_text, redact_value
from src.config import get_settings
from src.ingestion.schemas import EventType, IncomingCallPayload, IncomingEvent, SpeakerType


class IngestionValidationError(ValueError):
    """Raised when an incoming call payload violates structural or safety invariants."""


class IdempotencyConflictError(Exception):
    """Raised when an existing call_id is re-submitted with a different payload."""

    def __init__(self, call_id: str) -> None:
        super().__init__(
            f"Call '{call_id}' already exists with a different payload; silent overwrite is forbidden."
        )
        self.call_id = call_id


@dataclass(frozen=True)
class NormalizedEvent:
    """Canonical event used by detectors (ephemeral raw_content never persisted directly)."""

    event_id: str
    seq_index: int
    event_type: EventType
    speaker: SpeakerType
    timestamp: datetime
    raw_content: str
    redacted_content: str
    tool_name: str | None
    authorized: bool | None
    action: str | None
    granted: bool | None
    disclosure_type: str | None
    metadata: Dict[str, Any]
    redacted_metadata: Dict[str, Any]


@dataclass(frozen=True)
class NormalizedCall:
    """Canonical call representation ready for policy evaluation and persistence."""

    call_id: str
    agent_id: str
    channel: str
    started_at: datetime
    ended_at: datetime
    payload_hash: str
    events: List[NormalizedEvent]
    turn_count: int
    event_count: int
    duplicate_events_deduped: int
    out_of_order_timestamps: bool
    redacted_summary: str
    redacted_metadata: Dict[str, Any] = field(default_factory=dict)


def _canonical_event_hash(ev: IncomingEvent) -> str:
    canonical = {
        "event_type": ev.event_type.value,
        "speaker": ev.speaker.value if ev.speaker else "system",
        "timestamp": ev.timestamp.isoformat(),
        "content": ev.content,
        "tool_name": ev.tool_name,
        "authorized": ev.authorized,
        "action": ev.action,
        "granted": ev.granted,
        "disclosure_type": ev.disclosure_type,
        "metadata": ev.metadata,
    }
    return hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def normalize_call_payload(payload: IncomingCallPayload) -> NormalizedCall:
    """
    Validate, deduplicate, chronologically order, and PII-redact an incoming call.

    - Assigns UUIDv4 call_id if missing.
    - Deduplicates identical duplicate event_ids idempotently.
    - Rejects conflicting duplicate event_ids.
    - Orders out-of-order timestamps deterministically while flagging the anomaly.
    - Enforces configurable max_events_per_call and max_transcript_chars bounds.
    """
    settings = get_settings()
    call_id = payload.call_id or f"call-{uuid.uuid4()}"

    combined_events: List[IncomingEvent] = []
    for idx, turn in enumerate(payload.transcript):
        combined_events.append(
            IncomingEvent(
                event_id=turn.event_id or f"turn-{idx + 1}",
                event_type=EventType.UTTERANCE,
                speaker=turn.speaker,
                timestamp=turn.timestamp,
                content=turn.content or "",
                metadata=turn.metadata,
            )
        )
    combined_events.extend(payload.events)

    if not combined_events:
        raise IngestionValidationError("Call contains zero processable events")

    if len(combined_events) > settings.max_events_per_call:
        raise IngestionValidationError(
            f"Call exceeds maximum event limit ({len(combined_events)} > {settings.max_events_per_call})"
        )

    total_chars = sum(len(ev.content) for ev in combined_events)
    if total_chars > settings.max_transcript_chars:
        raise IngestionValidationError(
            f"Call transcript exceeds maximum character limit ({total_chars} > {settings.max_transcript_chars})"
        )

    # Deduplicate events by event_id
    seen_hashes: Dict[str, str] = {}
    deduped_events: List[tuple[int, IncomingEvent]] = []
    duplicate_count = 0

    for original_idx, ev in enumerate(combined_events):
        eid = ev.event_id or f"evt-{original_idx + 1}"
        ev_copy = ev.model_copy(update={"event_id": eid})
        ev_hash = _canonical_event_hash(ev_copy)

        if eid in seen_hashes:
            if seen_hashes[eid] == ev_hash:
                duplicate_count += 1
                continue
            raise IngestionValidationError(
                f"Conflicting duplicate event_id '{eid}' in call '{call_id}'"
            )

        seen_hashes[eid] = ev_hash
        deduped_events.append((original_idx, ev_copy))

    # Detect out-of-order timestamps before sorting deterministically
    out_of_order = False
    for i in range(1, len(deduped_events)):
        if deduped_events[i][1].timestamp < deduped_events[i - 1][1].timestamp:
            out_of_order = True
            break

    sorted_events = sorted(deduped_events, key=lambda pair: (pair[1].timestamp, pair[0]))

    normalized_events: List[NormalizedEvent] = []
    turn_count = 0
    for seq_idx, (_orig_idx, ev) in enumerate(sorted_events):
        if ev.event_type == EventType.UTTERANCE:
            turn_count += 1
        redacted_content = redact_text(ev.content)
        redacted_meta = redact_value(
            {
                **ev.metadata,
                **({"tool_name": ev.tool_name} if ev.tool_name else {}),
                **({"authorized": ev.authorized} if ev.authorized is not None else {}),
                **({"action": ev.action} if ev.action else {}),
                **({"granted": ev.granted} if ev.granted is not None else {}),
                **({"disclosure_type": ev.disclosure_type} if ev.disclosure_type else {}),
            }
        )
        normalized_events.append(
            NormalizedEvent(
                event_id=ev.event_id or f"evt-{seq_idx + 1}",
                seq_index=seq_idx,
                event_type=ev.event_type,
                speaker=ev.speaker or SpeakerType.SYSTEM,
                timestamp=ev.timestamp,
                raw_content=ev.content,
                redacted_content=redacted_content,
                tool_name=ev.tool_name,
                authorized=ev.authorized,
                action=ev.action,
                granted=ev.granted,
                disclosure_type=ev.disclosure_type,
                metadata=ev.metadata,
                redacted_metadata=redacted_meta,
            )
        )

    started_at = payload.started_at or normalized_events[0].timestamp
    ended_at = payload.ended_at or normalized_events[-1].timestamp
    if ended_at < started_at:
        raise IngestionValidationError("Call ended_at precedes earliest event timestamp")

    canonical_payload = {
        "call_id": call_id,
        "agent_id": payload.agent_id,
        "channel": payload.channel,
        "started_at": started_at.isoformat(),
        "ended_at": ended_at.isoformat(),
        "events": [
            {
                "event_id": ev.event_id,
                "event_type": ev.event_type.value,
                "speaker": ev.speaker.value,
                "timestamp": ev.timestamp.isoformat(),
                "content": ev.raw_content,
                "tool_name": ev.tool_name,
                "authorized": ev.authorized,
                "action": ev.action,
                "granted": ev.granted,
                "disclosure_type": ev.disclosure_type,
                "metadata": ev.metadata,
            }
            for ev in normalized_events
        ],
        "metadata": payload.metadata,
    }
    payload_hash = hashlib.sha256(
        json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    first_utterance = next(
        (ev.redacted_content for ev in normalized_events if ev.event_type == EventType.UTTERANCE),
        "",
    )
    redacted_summary = (
        first_utterance[:180] + ("..." if len(first_utterance) > 180 else "")
        if first_utterance
        else f"{len(normalized_events)} structured events"
    )
    redacted_meta = redact_value(
        {
            **payload.metadata,
            "duplicate_events_deduped": duplicate_count,
            "out_of_order_timestamps": out_of_order,
        }
    )

    return NormalizedCall(
        call_id=call_id,
        agent_id=payload.agent_id,
        channel=payload.channel,
        started_at=started_at,
        ended_at=ended_at,
        payload_hash=payload_hash,
        events=normalized_events,
        turn_count=turn_count,
        event_count=len(normalized_events),
        duplicate_events_deduped=duplicate_count,
        out_of_order_timestamps=out_of_order,
        redacted_summary=redacted_summary,
        redacted_metadata=redacted_meta,
    )

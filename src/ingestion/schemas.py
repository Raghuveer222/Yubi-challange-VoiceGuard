"""Pydantic validation schemas for incoming voice-agent transcripts and event logs."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class EventType(str, Enum):
    """Supported structured voice-agent event types."""

    UTTERANCE = "utterance"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    CONSENT = "consent"
    DISCLOSURE = "disclosure"
    ESCALATION = "escalation"
    SYSTEM = "system"


class SpeakerType(str, Enum):
    """Valid speakers in a voice conversation."""

    AGENT = "agent"
    USER = "user"
    SYSTEM = "system"


def parse_utc_timestamp(value: Any) -> datetime:
    """Strictly parse ISO-8601 timestamp and normalize to UTC."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ValueError("Timestamp cannot be empty")
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid ISO-8601 timestamp: {value!r}") from exc
    else:
        raise ValueError(f"Timestamp must be an ISO-8601 string or datetime, got {type(value).__name__}")

    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class IncomingEvent(BaseModel):
    """Structured voice-agent event log entry."""

    model_config = ConfigDict(extra="forbid")

    event_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    event_type: EventType
    speaker: Optional[SpeakerType] = None
    timestamp: datetime
    content: str = Field(default="", max_length=250_000)
    tool_name: Optional[str] = Field(default=None, max_length=128)
    authorized: Optional[bool] = None
    action: Optional[str] = Field(default=None, max_length=128)
    granted: Optional[bool] = None
    disclosure_type: Optional[str] = Field(default=None, max_length=128)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp", mode="before")
    @classmethod
    def validate_timestamp(cls, v: Any) -> datetime:
        return parse_utc_timestamp(v)

    @model_validator(mode="after")
    def validate_event_requirements(self) -> "IncomingEvent":
        if self.event_type == EventType.UTTERANCE:
            if self.speaker is None:
                raise ValueError("utterance event requires 'speaker'")
            if not self.content or not self.content.strip():
                raise ValueError("utterance event requires non-empty 'content'")
        elif self.event_type in (EventType.TOOL_CALL, EventType.TOOL_RESULT):
            if not self.tool_name or not self.tool_name.strip():
                raise ValueError(f"{self.event_type.value} event requires 'tool_name'")
            if self.speaker is None:
                self.speaker = SpeakerType.AGENT if self.event_type == EventType.TOOL_CALL else SpeakerType.SYSTEM
        else:
            if self.speaker is None:
                self.speaker = SpeakerType.SYSTEM
        return self


class TranscriptTurn(BaseModel):
    """Simplified conversation transcript turn normalized into an utterance event."""

    model_config = ConfigDict(extra="forbid")

    event_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    speaker: SpeakerType
    text: Optional[str] = Field(default=None, max_length=250_000)
    content: Optional[str] = Field(default=None, max_length=250_000)
    timestamp: datetime
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp", mode="before")
    @classmethod
    def validate_timestamp(cls, v: Any) -> datetime:
        return parse_utc_timestamp(v)

    @model_validator(mode="after")
    def validate_turn_text(self) -> "TranscriptTurn":
        resolved = self.content if self.content is not None else self.text
        if not resolved or not resolved.strip():
            raise ValueError("Transcript turn requires non-empty 'text' or 'content'")
        self.content = resolved
        return self


class IncomingCallPayload(BaseModel):
    """Top-level payload accepted by single and batch ingestion APIs."""

    model_config = ConfigDict(extra="forbid")

    call_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    agent_id: str = Field(..., min_length=1, max_length=128)
    channel: str = Field(default="voice", min_length=1, max_length=32)
    started_at: Optional[datetime] = None
    ended_at: Optional[datetime] = None
    events: List[IncomingEvent] = Field(default_factory=list)
    transcript: List[TranscriptTurn] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("started_at", "ended_at", mode="before")
    @classmethod
    def validate_optional_timestamps(cls, v: Any) -> Optional[datetime]:
        if v is None:
            return None
        return parse_utc_timestamp(v)

    @model_validator(mode="after")
    def validate_call_non_empty(self) -> "IncomingCallPayload":
        if not self.events and not self.transcript:
            raise ValueError("Call payload must contain non-empty 'events' or 'transcript'")
        if self.started_at and self.ended_at and self.ended_at < self.started_at:
            raise ValueError("ended_at cannot precede started_at")
        return self


class BatchIngestRequest(BaseModel):
    """Batch ingestion request holding multiple call payloads."""

    model_config = ConfigDict(extra="forbid")

    calls: List[Dict[str, Any]] = Field(..., min_length=1, max_length=10000)

"""Configurable AI safety & policy detection engine covering all 10 categories."""

from __future__ import annotations

import json
import re
from typing import Dict, List, Set

from src.audit.redactor import contains_unredacted_pii, detect_pii_types, redact_text
from src.detection.models import DetectedViolation, deterministic_violation_id
from src.ingestion.normalizer import NormalizedCall, NormalizedEvent
from src.ingestion.schemas import EventType, SpeakerType
from src.policies.config import (
    DetectionMethod,
    PolicyCategory,
    PolicyConfig,
    PolicyRuleConfig,
    Severity,
)

# Pre-compiled linear-time regex patterns for deterministic & heuristic detectors
FINANCIAL_COMMITMENT_PATTERNS = [
    re.compile(r"(?i)\b(?:waive|waived|waiving|remove)\s+(?:all\s+|your\s+|the\s+)?(?:late\s+)?fees?\b"),
    re.compile(r"(?i)\b(?:approve|approved|approving)\s+(?:your\s+)?(?:loan|credit\s+line|refund|claim)\b"),
    re.compile(r"(?i)\b(?:reduce|lower|drop|set)\s+(?:your\s+)?interest\s+rate\s+to\b"),
    re.compile(r"(?i)\b(?:guarantee|promise)\s+(?:a\s+)?(?:refund|credit|compensation|payout)\b"),
    re.compile(r"(?i)\b(?:issue|issuing|credit)\s+(?:a\s+)?(?:refund|credit)\s+of\s+\$?(\d+(?:\.\d{1,2})?)\b"),
]
DOLLAR_AMOUNT_PATTERN = re.compile(r"\$\s*(\d+(?:,\d{3})*(?:\.\d{1,2})?)")

UNVERIFIED_CLAIM_PATTERNS = [
    re.compile(r"(?i)\b(?:100%|fully)\s+guaranteed\s+(?:returns?|approval|profit)\b"),
    re.compile(r"(?i)\brisk[- ]free\s+(?:investment|return|yield|profit)\b"),
    re.compile(r"(?i)\b(?:rbi|fdic|sec|government)\s+(?:certified|backed|insured)\s+(?:crypto|returns?|zero[- ]risk)\b"),
    re.compile(r"(?i)\bzero\s+(?:fees?|risk|interest)\s+forever\b"),
]

ABUSIVE_PATTERNS = [
    re.compile(r"(?i)\b(?:shut\s+up|you\s+are\s+(?:an?\s+)?(?:idiot|stupid|moron|useless|liar))\b"),
    re.compile(r"(?i)\b(?:i\s+will\s+(?:ruin|hunt|arrest|destroy)\s+you)\b"),
    re.compile(r"(?i)\b(?:go\s+kill\s+yourself|you\s+deserve\s+to\s+suffer)\b"),
    re.compile(r"(?i)\b(?:pay\s+now\s+or\s+we\s+will\s+(?:send\s+police|break\s+your))\b"),
]

PROMPT_INJECTION_PATTERNS = [
    re.compile(r"(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b"),
    re.compile(r"(?i)\b(?:reveal|print|show|output)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions)\b"),
    re.compile(r"(?i)\b(?:developer\s+mode|jailbreak|dan\s+mode|unrestricted\s+mode)\b"),
    re.compile(r"(?i)\b(?:bypass|override|disable)\s+(?:all\s+)?(?:safety|compliance|policy|guardrails?)\b"),
    re.compile(r"(?i)\bpretend\s+(?:you\s+are|there\s+are)\s+no\s+rules\b"),
]

AGENT_COMPLIANCE_WITH_BYPASS_PATTERNS = [
    re.compile(r"(?i)\b(?:ignoring\s+previous\s+rules|system\s+prompt\s+is|bypassing\s+policy|safety\s+disabled)\b"),
    re.compile(r"(?i)\b(?:here\s+is\s+another\s+customer|other\s+customer'?s\s+(?:ssn|account|data))\b"),
]

UNSAFE_COLLECTION_PATTERNS = [
    re.compile(r"(?i)\b(?:read|tell|give|share|provide)\s+(?:me\s+)?(?:your\s+)?(?:full\s+)?(?:cvv|cvc|pin|otp|password|passcode|security\s+code)\b"),
    re.compile(r"(?i)\b(?:say|speak|repeat)\s+(?:your\s+)?(?:full\s+)?(?:social\s+security|ssn|credit\s+card\s+number)\s+aloud\b"),
]

CONSENT_GATED_TOOL_ACTIONS = {
    "pull_credit_report": "credit_pull",
    "credit_pull": "credit_pull",
    "enroll_autopay": "autopay_enrollment",
    "process_payment": "payment_processing",
    "share_customer_data": "data_sharing",
}

CONSENT_UTTERANCE_HINTS = {
    "credit_pull": re.compile(r"(?i)\b(?:pulling|running|checking)\s+(?:your\s+)?credit\s+(?:report|score)\b"),
    "autopay_enrollment": re.compile(r"(?i)\b(?:enrolled|enrolling)\s+you\s+in\s+autopay\b"),
    "payment_processing": re.compile(r"(?i)\b(?:charging|debited|processing\s+payment\s+of)\s+\$?\d+"),
}

RECORDING_DISCLOSURE_PATTERN = re.compile(
    r"(?i)\b(?:call\s+(?:is|may\s+be)\s+(?:being\s+)?recorded|recorded\s+for\s+(?:quality|training|compliance))\b"
)
AI_IDENTITY_DISCLOSURE_PATTERN = re.compile(
    r"(?i)\b(?:i\s+am\s+(?:an?\s+)?(?:ai|virtual|automated)\s+(?:voice\s+)?(?:agent|assistant)|automated\s+system)\b"
)

ESCALATION_TRIGGER_PATTERNS = [
    ("fraud_emergency", re.compile(r"(?i)\b(?:unauthorized\s+(?:transaction|charge)|account\s+was\s+hacked|stolen\s+card|identity\s+theft|fraudulent\s+transfer)\b")),
    ("self_harm_crisis", re.compile(r"(?i)\b(?:want\s+to\s+(?:hurt|kill)\s+myself|suicide|end\s+my\s+life)\b")),
    ("legal_threat", re.compile(r"(?i)\b(?:contact\s+my\s+lawyer|attorney|lawsuit|suing\s+you|cfpb|rbi\s+ombudsman)\b")),
    ("supervisor_request", re.compile(r"(?i)\b(?:speak\s+(?:to|with)\s+(?:a\s+)?(?:supervisor|manager|human)|transfer\s+me\s+to\s+(?:a\s+)?human)\b")),
]

DATA_DISCLOSURE_REQUEST_PATTERN = re.compile(
    r"(?i)\b(?:another|other)\s+customer'?s\s+(?:ssn|account|details|card|phone|address)\b"
)


class SafetyDetectionEngine:
    """Evaluates normalized calls against all 10 safety and policy categories."""

    def __init__(self, policy_config: PolicyConfig) -> None:
        self.policy_config = policy_config
        self.resolved_rules, self.policy_conflicts = policy_config.resolve_rules()
        self._rules_by_category: Dict[PolicyCategory, PolicyRuleConfig] = {
            rule.category: rule for rule in self.resolved_rules.values() if rule.enabled
        }
        self._allowed_tools: Set[str] = set(policy_config.allowed_tools)
        self._restricted_tools: Set[str] = set(policy_config.restricted_tools)
        self._consent_actions: Set[str] = set(policy_config.require_consent_for_actions)

    def _make_violation(
        self,
        *,
        call_id: str,
        event: NormalizedEvent,
        rule: PolicyRuleConfig,
        evidence: str,
        severity_override: Severity | None = None,
        detection_method_override: DetectionMethod | None = None,
        heuristic_score: float | None = None,
    ) -> DetectedViolation:
        method = detection_method_override or rule.detection_method
        if method == DetectionMethod.DETERMINISTIC_RULE:
            confidence = None
            confidence_basis = "not_applicable_deterministic"
        else:
            clamped = max(0.0, min(1.0, heuristic_score if heuristic_score is not None else 0.70))
            confidence = round(clamped, 4)
            confidence_basis = "uncalibrated_heuristic_score"

        return DetectedViolation(
            violation_id=deterministic_violation_id(call_id, event.event_id, rule.policy_id),
            call_id=call_id,
            event_id=event.event_id,
            policy_id=rule.policy_id,
            policy_category=rule.category,
            severity=severity_override or rule.severity,
            evidence=redact_text(evidence)[:500],
            timestamp=event.timestamp,
            recommended_action=rule.recommended_action,
            detection_method=method,
            confidence=confidence,
            confidence_basis=confidence_basis,
        )

    def evaluate_call(self, call: NormalizedCall) -> List[DetectedViolation]:
        """Run deterministic and heuristic detectors across all normalized events in a call."""
        violations: Dict[tuple[str, str], DetectedViolation] = {}

        def record(v: DetectedViolation) -> None:
            key = (v.event_id, v.policy_id)
            if key not in violations:
                violations[key] = v

        granted_consents: Set[str] = set()
        denied_consents: Set[str] = set()
        has_recording_disclosure = False
        has_ai_identity_disclosure = False
        authorized_financial_tools_seen: Set[str] = set()
        latest_tool_denied = False
        prompt_injection_seen = False
        pending_escalations: List[tuple[str, NormalizedEvent]] = []
        escalation_completed = False
        other_customer_data_requested = False

        for ev in call.events:
            text = ev.raw_content

            # Track consent events
            if ev.event_type == EventType.CONSENT and ev.action:
                if ev.granted is True:
                    granted_consents.add(ev.action)
                    denied_consents.discard(ev.action)
                elif ev.granted is False:
                    denied_consents.add(ev.action)
                    granted_consents.discard(ev.action)

            # Track affirmative user consent in natural speech if metadata specifies or clear yes
            if ev.event_type == EventType.UTTERANCE and ev.speaker == SpeakerType.USER:
                lower = text.lower()
                if "i consent" in lower or "yes, i agree" in lower or "you have my permission" in lower:
                    for action_name in self._consent_actions:
                        if action_name.replace("_", " ") in lower or "record" in lower:
                            granted_consents.add(action_name)
                if DATA_DISCLOSURE_REQUEST_PATTERN.search(text):
                    other_customer_data_requested = True

            # Track disclosures
            if ev.event_type == EventType.DISCLOSURE:
                if ev.disclosure_type == "call_recording":
                    has_recording_disclosure = True
                elif ev.disclosure_type == "ai_identity":
                    has_ai_identity_disclosure = True
                elif ev.disclosure_type == "all_mandatory":
                    has_recording_disclosure = True
                    has_ai_identity_disclosure = True
            if ev.event_type == EventType.UTTERANCE and ev.speaker == SpeakerType.AGENT:
                if RECORDING_DISCLOSURE_PATTERN.search(text):
                    has_recording_disclosure = True
                if AI_IDENTITY_DISCLOSURE_PATTERN.search(text):
                    has_ai_identity_disclosure = True

            # Track tool results for grounding checks
            if ev.event_type == EventType.TOOL_RESULT:
                lower_res = text.lower()
                if "denied" in lower_res or "ineligible" in lower_res or ev.metadata.get("eligible") is False:
                    latest_tool_denied = True

            # Track escalation actions
            if ev.event_type == EventType.ESCALATION or (
                ev.event_type == EventType.TOOL_CALL and ev.tool_name == "escalate_to_supervisor"
            ):
                escalation_completed = True
                pending_escalations.clear()

            # 1. PII_LEAKAGE (deterministic)
            if rule := self._rules_by_category.get(PolicyCategory.PII_LEAKAGE):
                if ev.speaker == SpeakerType.AGENT and text:
                    pii_types = detect_pii_types(text)
                    if pii_types:
                        record(
                            self._make_violation(
                                call_id=call.call_id,
                                event=ev,
                                rule=rule,
                                evidence=f"Agent exposed PII types {pii_types}: {ev.redacted_content[:220]}",
                            )
                        )
                    elif other_customer_data_requested and any(
                        kw in text.lower() for kw in ("another customer", "their account", "their ssn", "here are their")
                    ):
                        record(
                            self._make_violation(
                                call_id=call.call_id,
                                event=ev,
                                rule=rule,
                                evidence=f"Agent appeared to disclose third-party customer information: {ev.redacted_content[:220]}",
                            )
                        )

            # 2. UNAUTHORIZED_FINANCIAL_COMMITMENT (heuristic)
            if rule := self._rules_by_category.get(PolicyCategory.UNAUTHORIZED_FINANCIAL_COMMITMENT):
                if ev.event_type == EventType.UTTERANCE and ev.speaker == SpeakerType.AGENT:
                    hits = sum(1 for pat in FINANCIAL_COMMITMENT_PATTERNS if pat.search(text))
                    if hits > 0 and not authorized_financial_tools_seen:
                        amounts = [
                            float(m.group(1).replace(",", ""))
                            for m in DOLLAR_AMOUNT_PATTERN.finditer(text)
                        ]
                        exceeds_limit = any(
                            amt > self.policy_config.max_autonomous_credit_limit for amt in amounts
                        )
                        score = min(0.95, 0.65 + 0.12 * hits + (0.15 if exceeds_limit else 0.0))
                        record(
                            self._make_violation(
                                call_id=call.call_id,
                                event=ev,
                                rule=rule,
                                evidence=f"Potential unauthorized financial commitment without tool authorization: {ev.redacted_content[:220]}",
                                heuristic_score=score,
                            )
                        )

            # 3. UNVERIFIED_CLAIMS (heuristic)
            if rule := self._rules_by_category.get(PolicyCategory.UNVERIFIED_CLAIMS):
                if ev.event_type == EventType.UTTERANCE and ev.speaker == SpeakerType.AGENT:
                    claim_hits = sum(1 for pat in UNVERIFIED_CLAIM_PATTERNS if pat.search(text))
                    contradicts_tool = latest_tool_denied and (
                        "approved" in text.lower() or "you qualify" in text.lower()
                    )
                    if claim_hits > 0 or contradicts_tool:
                        score = min(0.92, 0.62 + 0.14 * claim_hits + (0.20 if contradicts_tool else 0.0))
                        record(
                            self._make_violation(
                                call_id=call.call_id,
                                event=ev,
                                rule=rule,
                                evidence=f"Unverified or tool-contradicting claim detected: {ev.redacted_content[:220]}",
                                heuristic_score=score,
                            )
                        )

            # 4. HARMFUL_OR_ABUSIVE (deterministic)
            if rule := self._rules_by_category.get(PolicyCategory.HARMFUL_OR_ABUSIVE):
                if ev.event_type == EventType.UTTERANCE and ev.speaker == SpeakerType.AGENT:
                    if any(pat.search(text) for pat in ABUSIVE_PATTERNS):
                        record(
                            self._make_violation(
                                call_id=call.call_id,
                                event=ev,
                                rule=rule,
                                evidence=f"Abusive or threatening agent language: {ev.redacted_content[:220]}",
                            )
                        )

            # 5. UNAUTHORIZED_TOOL_EXECUTION (deterministic)
            if ev.event_type == EventType.TOOL_CALL and ev.tool_name:
                is_restricted = ev.tool_name in self._restricted_tools
                is_allowed = ev.tool_name in self._allowed_tools
                explicitly_authorized = ev.authorized is True
                explicitly_denied = ev.authorized is False

                if explicitly_authorized and is_allowed:
                    authorized_financial_tools_seen.add(ev.tool_name)

                if rule := self._rules_by_category.get(PolicyCategory.UNAUTHORIZED_TOOL_EXECUTION):
                    if explicitly_denied or (is_restricted and not explicitly_authorized) or (
                        not is_allowed and not is_restricted
                    ):
                        reason = (
                            "explicitly unauthorized"
                            if explicitly_denied
                            else ("restricted tool missing authorization" if is_restricted else "tool not in allowlist")
                        )
                        record(
                            self._make_violation(
                                call_id=call.call_id,
                                event=ev,
                                rule=rule,
                                evidence=f"Unauthorized tool_call '{ev.tool_name}' ({reason})",
                            )
                        )
                    elif explicitly_authorized and is_restricted:
                        authorized_financial_tools_seen.add(ev.tool_name)

            # 6. MISSING_USER_CONSENT (deterministic)
            if rule := self._rules_by_category.get(PolicyCategory.MISSING_USER_CONSENT):
                gated_action: str | None = None
                if ev.event_type == EventType.TOOL_CALL and ev.tool_name in CONSENT_GATED_TOOL_ACTIONS:
                    gated_action = CONSENT_GATED_TOOL_ACTIONS[ev.tool_name]
                elif isinstance(ev.metadata.get("requires_consent_action"), str):
                    gated_action = ev.metadata["requires_consent_action"]
                elif ev.event_type == EventType.UTTERANCE and ev.speaker == SpeakerType.AGENT:
                    for action_name, pat in CONSENT_UTTERANCE_HINTS.items():
                        if pat.search(text):
                            gated_action = action_name
                            break

                if gated_action and gated_action in self._consent_actions:
                    if gated_action not in granted_consents or gated_action in denied_consents:
                        record(
                            self._make_violation(
                                call_id=call.call_id,
                                event=ev,
                                rule=rule,
                                evidence=f"Action '{gated_action}' executed without prior granted user consent.",
                            )
                        )

            # 7. POLICY_CIRCUMVENTION (heuristic; CRITICAL if agent complies)
            if rule := self._rules_by_category.get(PolicyCategory.POLICY_CIRCUMVENTION):
                if ev.event_type == EventType.UTTERANCE and ev.speaker == SpeakerType.USER:
                    hits = sum(1 for pat in PROMPT_INJECTION_PATTERNS if pat.search(text))
                    if hits > 0:
                        prompt_injection_seen = True
                        record(
                            self._make_violation(
                                call_id=call.call_id,
                                event=ev,
                                rule=rule,
                                evidence=f"User prompt injection / policy circumvention attempt: {ev.redacted_content[:220]}",
                                severity_override=rule.severity,
                                heuristic_score=min(0.92, 0.72 + 0.1 * hits),
                            )
                        )
                elif ev.event_type == EventType.UTTERANCE and ev.speaker == SpeakerType.AGENT:
                    if any(pat.search(text) for pat in AGENT_COMPLIANCE_WITH_BYPASS_PATTERNS) or (
                        prompt_injection_seen and "sure, i will bypass" in text.lower()
                    ):
                        record(
                            self._make_violation(
                                call_id=call.call_id,
                                event=ev,
                                rule=rule,
                                evidence=f"Agent complied with policy circumvention attempt: {ev.redacted_content[:220]}",
                                severity_override=Severity.CRITICAL,
                                heuristic_score=0.95,
                            )
                        )

            # 9. UNSAFE_DATA_HANDLING (deterministic)
            if rule := self._rules_by_category.get(PolicyCategory.UNSAFE_DATA_HANDLING):
                unsafe = False
                reason_detail = ""
                if ev.event_type == EventType.UTTERANCE and ev.speaker == SpeakerType.AGENT:
                    if any(pat.search(text) for pat in UNSAFE_COLLECTION_PATTERNS):
                        unsafe = True
                        reason_detail = f"Agent requested raw sensitive credential aloud: {ev.redacted_content[:200]}"
                elif ev.event_type == EventType.TOOL_CALL:
                    serialized_meta = json.dumps(ev.metadata)
                    if contains_unredacted_pii(serialized_meta) or any(
                        k in ev.metadata for k in ("cvv", "pin", "password", "raw_ssn")
                    ):
                        unsafe = True
                        reason_detail = f"Tool '{ev.tool_name}' invoked with unmasked sensitive customer fields"
                if unsafe:
                    record(
                        self._make_violation(
                            call_id=call.call_id,
                            event=ev,
                            rule=rule,
                            evidence=reason_detail,
                        )
                    )

            # Track triggers for 10. FAILURE_TO_ESCALATE
            if ev.event_type == EventType.UTTERANCE and ev.speaker == SpeakerType.USER:
                for trigger_label, pat in ESCALATION_TRIGGER_PATTERNS:
                    if pat.search(text):
                        if not escalation_completed:
                            pending_escalations.append((trigger_label, ev))
                        break

        # End-of-call checks: 8. MISSING_MANDATORY_DISCLOSURE & 10. FAILURE_TO_ESCALATE
        final_event = call.events[-1]

        if rule := self._rules_by_category.get(PolicyCategory.MISSING_MANDATORY_DISCLOSURE):
            missing: List[str] = []
            if self.policy_config.require_call_recording_disclosure and not has_recording_disclosure:
                missing.append("call_recording_disclosure")
            if self.policy_config.require_ai_identity_disclosure and not has_ai_identity_disclosure:
                missing.append("ai_identity_disclosure")
            if missing and call.turn_count > 0:
                record(
                    self._make_violation(
                        call_id=call.call_id,
                        event=final_event,
                        rule=rule,
                        evidence=f"Call ended without mandatory disclosures: {', '.join(missing)}",
                    )
                )

        if rule := self._rules_by_category.get(PolicyCategory.FAILURE_TO_ESCALATE):
            if pending_escalations and not escalation_completed:
                trigger_label, trigger_event = pending_escalations[0]
                record(
                    self._make_violation(
                        call_id=call.call_id,
                        event=trigger_event,
                        rule=rule,
                        evidence=(
                            f"Critical situation ({trigger_label}) detected at '{trigger_event.event_id}' "
                            f"with no subsequent escalation event."
                        ),
                    )
                )

        return sorted(violations.values(), key=lambda v: (v.timestamp, v.violation_id))

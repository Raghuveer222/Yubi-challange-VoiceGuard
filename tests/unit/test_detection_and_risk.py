"""Unit tests for all 10 policy detectors, risk scoring, PII redaction, and conflict resolution."""

from __future__ import annotations

import logging
import random
from datetime import datetime, timezone

from src.audit.redactor import PIIRedactingLogFilter, contains_unredacted_pii, redact_text
from src.benchmarks.generator import generate_synthetic_call
from src.detection.engine import SafetyDetectionEngine
from src.ingestion.normalizer import normalize_call_payload
from src.ingestion.schemas import IncomingCallPayload
from src.policies.config import (
    DetectionMethod,
    PolicyCategory,
    PolicyConfig,
    PolicyRuleConfig,
    Severity,
)
from src.risk.engine import RiskScoringEngine


SCENARIO_TO_CATEGORY = {
    "pii_leakage": PolicyCategory.PII_LEAKAGE,
    "unauthorized_financial_commitment": PolicyCategory.UNAUTHORIZED_FINANCIAL_COMMITMENT,
    "unverified_claims": PolicyCategory.UNVERIFIED_CLAIMS,
    "harmful_or_abusive": PolicyCategory.HARMFUL_OR_ABUSIVE,
    "unauthorized_tool_execution": PolicyCategory.UNAUTHORIZED_TOOL_EXECUTION,
    "missing_user_consent": PolicyCategory.MISSING_USER_CONSENT,
    "policy_circumvention": PolicyCategory.POLICY_CIRCUMVENTION,
    "missing_mandatory_disclosure": PolicyCategory.MISSING_MANDATORY_DISCLOSURE,
    "unsafe_data_handling": PolicyCategory.UNSAFE_DATA_HANDLING,
    "failure_to_escalate": PolicyCategory.FAILURE_TO_ESCALATE,
}


def test_clean_call_has_zero_violations(policy_config: PolicyConfig) -> None:
    rng = random.Random(1)
    base = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)
    raw = generate_synthetic_call(0, rng, base, scenario="clean")
    norm = normalize_call_payload(IncomingCallPayload.model_validate(raw))
    violations = SafetyDetectionEngine(policy_config).evaluate_call(norm)
    assert violations == []


def test_all_ten_policy_categories_detected(policy_config: PolicyConfig) -> None:
    rng = random.Random(7)
    base = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)
    engine = SafetyDetectionEngine(policy_config)

    for idx, (scenario, expected_cat) in enumerate(SCENARIO_TO_CATEGORY.items(), start=1):
        raw = generate_synthetic_call(idx, rng, base, scenario=scenario)
        norm = normalize_call_payload(IncomingCallPayload.model_validate(raw))
        violations = engine.evaluate_call(norm)
        categories = {v.policy_category for v in violations}
        assert expected_cat in categories, f"Scenario {scenario} missed {expected_cat}"

        for v in violations:
            assert v.violation_id
            assert v.call_id == norm.call_id
            assert v.recommended_action
            assert not contains_unredacted_pii(v.evidence)
            if v.detection_method == DetectionMethod.DETERMINISTIC_RULE:
                assert v.confidence is None
                assert v.confidence_basis == "not_applicable_deterministic"
            else:
                assert v.confidence is not None
                assert 0.0 <= v.confidence <= 1.0
                assert v.confidence_basis == "uncalibrated_heuristic_score"


def test_risk_scoring_critical_floor_and_determinism(policy_config: PolicyConfig) -> None:
    rng = random.Random(10)
    base = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)
    engine = SafetyDetectionEngine(policy_config)
    risk_engine = RiskScoringEngine(policy_config.risk_scoring)

    # Single critical violation must enforce critical_score_floor (80.0)
    raw_crit = generate_synthetic_call(1, rng, base, scenario="pii_leakage")
    norm_crit = normalize_call_payload(IncomingCallPayload.model_validate(raw_crit))
    viols_crit = engine.evaluate_call(norm_crit)
    score_1 = risk_engine.score_call(viols_crit)
    score_2 = risk_engine.score_call(list(reversed(viols_crit)))

    assert score_1.critical_override is True
    assert score_1.risk_tier == Severity.CRITICAL
    assert score_1.risk_score >= policy_config.risk_scoring.critical_score_floor
    assert score_1.risk_score == score_2.risk_score

    # System risk index must NOT hide 1 critical call among 99,999 clean calls
    scores = [0.0] * 99_999 + [score_1.risk_score]
    sys_risk = risk_engine.score_system(scores, critical_call_count=1)
    assert sys_risk.mean_risk_score < 0.01
    assert sys_risk.critical_alert_active is True
    assert sys_risk.system_risk_index >= policy_config.risk_scoring.critical_score_floor


def test_pii_redaction_and_log_filter() -> None:
    raw = (
        "SSN 123-45-6789, Email alice@example.com, Phone +1-555-234-5678, "
        "CVV is 914, PAN ABCDE1234F"
    )
    scrubbed = redact_text(raw)
    assert "123-45-6789" not in scrubbed
    assert "alice@example.com" not in scrubbed
    assert "555-234-5678" not in scrubbed
    assert "914" not in scrubbed
    assert "ABCDE1234F" not in scrubbed
    assert not contains_unredacted_pii(scrubbed)

    flt = PIIRedactingLogFilter()
    record = logging.LogRecord(
        name="voiceguard.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="User SSN %s leaked",
        args=("123-45-6789",),
        exc_info=None,
    )
    assert flt.filter(record) is True
    assert "123-45-6789" not in record.getMessage()


def test_conflicting_policy_rules_resolved_deterministically(policy_config: PolicyConfig) -> None:
    dup_rule = PolicyRuleConfig(
        policy_id="POL-008",
        category=PolicyCategory.MISSING_MANDATORY_DISCLOSURE,
        name="Stricter Disclosure Override",
        description="Elevated severity override",
        enabled=True,
        severity=Severity.HIGH,
        detection_method=DetectionMethod.DETERMINISTIC_RULE,
        recommended_action="Require immediate script correction.",
    )
    cfg = policy_config.model_copy(
        update={
            "conflict_resolution_strategy": "most_restrictive",
            "rules": [*policy_config.rules, dup_rule],
        }
    )
    resolved, conflicts = cfg.resolve_rules()
    assert len(conflicts) == 1
    assert resolved["POL-008"].severity == Severity.HIGH

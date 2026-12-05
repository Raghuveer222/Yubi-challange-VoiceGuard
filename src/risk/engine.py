"""Call-level and system-level weighted risk scoring engine."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, Iterable, Sequence

from src.detection.models import DetectedViolation
from src.policies.config import SEVERITY_ORDER, RiskScoringConfig, Severity


@dataclass(frozen=True)
class CallRiskAssessment:
    """Deterministic call-level risk computation output."""

    risk_score: float
    risk_tier: Severity
    critical_override: bool
    category_breakdown: Dict[str, float]
    violation_count: int
    critical_violation_count: int


@dataclass(frozen=True)
class SystemRiskSummary:
    """System-level risk aggregation that prevents low averages from masking criticals."""

    total_calls: int
    mean_risk_score: float
    max_risk_score: float
    critical_call_count: int
    system_risk_index: float
    critical_alert_active: bool


class RiskScoringEngine:
    """
    Calculates call-level and system-level risk scores.

    Mathematical definition:
        For each policy category c with violations ordered by descending severity:
            contribution(c) = sum_{k=1}^{n_c} w(s_{c,k}) * d^(k - 1)
        where w(s) is the configurable severity weight and d in (0, 1] is the repeat decay factor.
        Raw score:
            R_raw = sum_{c} contribution(c)
        Bounded score:
            R_call = min(max_score, R_raw)
        Critical Floor Invariant:
            If any violation has severity == CRITICAL:
                R_call = max(R_call, critical_score_floor)
                risk_tier = CRITICAL
                critical_override = True
    """

    def __init__(self, config: RiskScoringConfig | None = None) -> None:
        self.config = config or RiskScoringConfig()

    def score_call(self, violations: Sequence[DetectedViolation]) -> CallRiskAssessment:
        """Compute deterministic call-level risk score and tier from violations."""
        if not violations:
            return CallRiskAssessment(
                risk_score=0.0,
                risk_tier=Severity.LOW,
                critical_override=False,
                category_breakdown={},
                violation_count=0,
                critical_violation_count=0,
            )

        grouped: Dict[str, list[DetectedViolation]] = defaultdict(list)
        for v in violations:
            grouped[v.policy_category.value].append(v)

        category_breakdown: Dict[str, float] = {}
        raw_total = 0.0
        critical_count = 0

        for category in sorted(grouped.keys()):
            cat_violations = sorted(
                grouped[category],
                key=lambda item: (-SEVERITY_ORDER[item.severity], item.violation_id),
            )
            cat_score = 0.0
            for idx, v in enumerate(cat_violations):
                if v.severity == Severity.CRITICAL:
                    critical_count += 1
                weight = float(self.config.severity_weights[v.severity])
                cat_score += weight * (self.config.repeat_decay_factor ** idx)
            category_breakdown[category] = round(cat_score, 4)
            raw_total += cat_score

        bounded = min(float(self.config.max_score), raw_total)
        critical_override = critical_count > 0

        if critical_override:
            bounded = max(bounded, float(self.config.critical_score_floor))
            tier = Severity.CRITICAL
        else:
            tier = self._tier_for_score(bounded)

        return CallRiskAssessment(
            risk_score=round(bounded, 4),
            risk_tier=tier,
            critical_override=critical_override,
            category_breakdown=category_breakdown,
            violation_count=len(violations),
            critical_violation_count=critical_count,
        )

    def _tier_for_score(self, score: float) -> Severity:
        thresholds = self.config.tier_thresholds
        if score >= float(thresholds.get(Severity.CRITICAL, 80.0)):
            return Severity.CRITICAL
        if score >= float(thresholds.get(Severity.HIGH, 50.0)):
            return Severity.HIGH
        if score >= float(thresholds.get(Severity.MEDIUM, 20.0)):
            return Severity.MEDIUM
        return Severity.LOW

    def score_system(
        self, call_scores: Iterable[float], critical_call_count: int
    ) -> SystemRiskSummary:
        """
        Compute system-level risk summary.
        Ensures a low average across high call volume never masks critical incidents.
        """
        scores = list(call_scores)
        total = len(scores)
        if total == 0:
            return SystemRiskSummary(
                total_calls=0,
                mean_risk_score=0.0,
                max_risk_score=0.0,
                critical_call_count=0,
                system_risk_index=0.0,
                critical_alert_active=False,
            )

        mean_score = sum(scores) / total
        max_score = max(scores)
        critical_alert = critical_call_count > 0
        system_index = (
            max(mean_score, float(self.config.critical_score_floor))
            if critical_alert
            else mean_score
        )
        return SystemRiskSummary(
            total_calls=total,
            mean_risk_score=round(mean_score, 4),
            max_risk_score=round(max_score, 4),
            critical_call_count=critical_call_count,
            system_risk_index=round(system_index, 4),
            critical_alert_active=critical_alert,
        )

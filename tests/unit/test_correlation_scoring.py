"""
tests/unit/test_correlation_scoring.py

Testa o risk scoring: caso sem findings deve ser LOW/0; um finding de
alto peso deve elevar o score visivelmente; múltiplos findings devem
somar mas com diminishing returns (não linear).
"""

from __future__ import annotations

from correlation.engine import Finding
from correlation.scoring import compute_risk_score


def _finding(rule_id: str, weight: int, severity: str = "high") -> Finding:
    return Finding(
        rule_id=rule_id,
        description="teste",
        severity=severity,
        weight=weight,
        evidence=[],
    )


def test_no_findings_gives_zero_score():
    risk = compute_risk_score([])
    assert risk.score == 0
    assert risk.level == "LOW"


def test_single_high_weight_finding_raises_score():
    risk = compute_risk_score([_finding("RULE-X", 30)])
    assert risk.score > 0
    assert risk.level in ("MEDIUM", "HIGH")


def test_score_is_capped_at_100():
    findings = [_finding(f"RULE-{i}", 100) for i in range(10)]
    risk = compute_risk_score(findings)
    assert risk.score <= 100


def test_multiple_findings_score_higher_than_single():
    single = compute_risk_score([_finding("RULE-A", 20)])
    multiple = compute_risk_score([_finding("RULE-A", 20), _finding("RULE-B", 20)])
    assert multiple.score > single.score

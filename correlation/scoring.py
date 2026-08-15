"""
correlation/scoring.py

Converte a lista de Findings produzida pelo Correlation Engine em um
risk score de 0 a 100 para o caso, com um nível qualitativo (LOW /
MEDIUM / HIGH / CRITICAL).

A pontuação é a soma dos pesos das regras disparadas, com diminishing
returns (raiz quadrada do total) para evitar que um caso com muitos
findings de baixo peso pareça artificialmente mais grave que um caso
com poucos findings de peso alto — e limitada a 100.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, asdict

from correlation.engine import Finding


@dataclass
class RiskScore:
    score: int
    level: str
    finding_count: int
    contributing_rules: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


def _level_for_score(score: int) -> str:
    if score >= 70:
        return "CRITICAL"
    if score >= 40:
        return "HIGH"
    if score >= 15:
        return "MEDIUM"
    return "LOW"


def compute_risk_score(findings: list[Finding]) -> RiskScore:
    if not findings:
        return RiskScore(score=0, level="LOW", finding_count=0, contributing_rules=[])

    raw_total = sum(f.weight for f in findings)
    # Normaliza a soma bruta (pode passar de 100 com muitos findings)
    # aplicando uma curva côncava, depois limita a 100.
    dampened = math.sqrt(raw_total) * 10
    score = min(100, round(dampened))

    return RiskScore(
        score=score,
        level=_level_for_score(score),
        finding_count=len(findings),
        contributing_rules=[f.rule_id for f in findings],
    )

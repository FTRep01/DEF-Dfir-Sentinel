"""
timeline/normalizer.py

Define o schema unificado de evento usado na Super Timeline, e as
heurísticas de tagging MITRE ATT&CK aplicadas a processos suspeitos
no momento da normalização (baseado em nome/linha de comando).

Manter essas heurísticas centralizadas aqui (em vez de espalhadas
pelos collectors) facilita auditoria e extensão do conjunto de
regras.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict


@dataclass
class Event:
    timestamp: str          # ISO-8601 UTC
    source: str              # ex: "process", "network"
    event_type: str          # ex: "process_created", "network_connection"
    description: str
    severity: str             # low | medium | high
    mitre: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


# Heurísticas simples de MITRE ATT&CK a partir de nome/cmdline de
# processo. Cada regra: (regex, [técnicas], severidade).
# Este conjunto é deliberadamente pequeno e legível — o objetivo é
# demonstrar o mecanismo de correlação, não ser um motor de detecção
# exaustivo (para isso, o projeto usaria assinaturas YARA/Sigma).
PROCESS_MITRE_RULES: list[tuple[re.Pattern, list[str], str]] = [
    (re.compile(r"powershell.*-enc(odedcommand)?\b", re.I), ["T1059.001"], "high"),
    (re.compile(r"\bpowershell\b", re.I), ["T1059.001"], "medium"),
    (re.compile(r"\bcmd\.exe\b.*\/c\b", re.I), ["T1059.003"], "medium"),
    (re.compile(r"\b(wget|curl)\b.*https?://", re.I), ["T1105"], "medium"),
    (re.compile(r"\bschtasks\b|\bat\.exe\b|crontab\b", re.I), ["T1053"], "medium"),
    (re.compile(r"\bmimikatz\b", re.I), ["T1003"], "high"),
    (re.compile(r"\breg(\.exe)?\s+add\b.*\\run\b", re.I), ["T1547.001"], "high"),
    (re.compile(r"\bnc(\.exe)?\s+-e\b|\bnetcat\b", re.I), ["T1059", "T1071"], "high"),
    (re.compile(r"\bbase64\s+-d\b|\bfrombase64string\b", re.I), ["T1027", "T1140"], "medium"),
]


def classify_process(name: str | None, cmdline: str | None) -> tuple[list[str], str]:
    """Aplica as heurísticas MITRE a um processo. Retorna a lista de
    técnicas identificadas e a maior severidade encontrada.
    """
    text = f"{name or ''} {cmdline or ''}"
    techniques: list[str] = []
    severity = "low"
    severity_rank = {"low": 0, "medium": 1, "high": 2}

    for pattern, mitre_ids, sev in PROCESS_MITRE_RULES:
        if pattern.search(text):
            for mitre_id in mitre_ids:
                if mitre_id not in techniques:
                    techniques.append(mitre_id)
            if severity_rank[sev] > severity_rank[severity]:
                severity = sev

    return techniques, severity

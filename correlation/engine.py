"""
correlation/engine.py

Aplica as regras de correlation/rules/rules.py sobre a timeline e os
IOCs de um caso, produzindo uma lista de Findings — o formato que
alimenta tanto o risk scoring quanto o relatório final.

Além das regras baseadas em MITRE, o engine tenta construir uma
"cadeia" simples: um processo suspeito cujo PID também aparece numa
conexão de rede é tratado como um finding de maior confiança do que
os dois eventos isolados (RULE-PROCESS-NETWORK-CHAIN).
"""

from __future__ import annotations

from dataclasses import dataclass, asdict

from correlation.rules.rules import RULES
from timeline.normalizer import Event


@dataclass
class Finding:
    rule_id: str
    description: str
    severity: str
    weight: int
    evidence: list[dict]

    def to_dict(self) -> dict:
        return asdict(self)


def _mitre_findings(events: list[Event]) -> list[Finding]:
    findings = []

    for rule in RULES:
        if rule.get("kind"):
            continue  # regras não-MITRE são tratadas separadamente

        matched_events = [
            e for e in events
            if any(
                m.startswith(prefix)
                for m in e.mitre
                for prefix in rule["mitre_prefixes"]
            )
        ]
        if matched_events:
            findings.append(
                Finding(
                    rule_id=rule["id"],
                    description=rule["description"],
                    severity=rule["severity"],
                    weight=rule["weight"],
                    evidence=[e.to_dict() for e in matched_events],
                )
            )

    return findings


def _ioc_findings(iocs: list[dict]) -> list[Finding]:
    rule = next(r for r in RULES if r["id"] == "RULE-EXTERNAL-IOC")
    external_iocs = [i for i in iocs if i["type"] in ("ip", "domain", "url")]

    if not external_iocs:
        return []

    return [
        Finding(
            rule_id=rule["id"],
            description=rule["description"],
            severity=rule["severity"],
            weight=rule["weight"],
            evidence=external_iocs,
        )
    ]


def _process_network_chain_findings(events: list[Event]) -> list[Finding]:
    rule = next(r for r in RULES if r["id"] == "RULE-PROCESS-NETWORK-CHAIN")

    suspicious_pids = {
        e.raw.get("pid") for e in events
        if e.source == "process" and e.mitre and e.raw.get("pid") is not None
    }
    network_pids = {
        e.raw.get("pid") for e in events
        if e.source == "network" and e.raw.get("pid") is not None
    }
    chained_pids = suspicious_pids & network_pids

    if not chained_pids:
        return []

    evidence = [
        e.to_dict() for e in events
        if e.raw.get("pid") in chained_pids and e.source in ("process", "network")
    ]

    return [
        Finding(
            rule_id=rule["id"],
            description=rule["description"],
            severity=rule["severity"],
            weight=rule["weight"],
            evidence=evidence,
        )
    ]


def correlate(events: list[Event], iocs: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    findings += _mitre_findings(events)
    findings += _ioc_findings(iocs)
    findings += _process_network_chain_findings(events)
    return findings

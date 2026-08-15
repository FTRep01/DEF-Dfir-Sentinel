"""
correlation/rules/rules.py

Conjunto de regras de correlação: cada regra descreve uma condição
observável na timeline (ex: presença de uma técnica MITRE) e o peso
que ela contribui para o risk score. Mantido como dados (lista de
dicts) em vez de lógica espalhada em ifs, para facilitar auditoria e
extensão — adicionar uma regra nova não deve exigir tocar no engine.
"""

from __future__ import annotations

RULES: list[dict] = [
    {
        "id": "RULE-MITRE-EXEC",
        "description": "Técnica de execução (TA0002) identificada na timeline",
        "mitre_prefixes": ["T1059"],
        "weight": 20,
        "severity": "high",
    },
    {
        "id": "RULE-MITRE-PERSISTENCE",
        "description": "Técnica de persistência (TA0003) identificada na timeline",
        "mitre_prefixes": ["T1547", "T1053"],
        "weight": 25,
        "severity": "high",
    },
    {
        "id": "RULE-MITRE-CREDENTIAL-ACCESS",
        "description": "Técnica de acesso a credenciais (TA0006) identificada",
        "mitre_prefixes": ["T1003"],
        "weight": 30,
        "severity": "high",
    },
    {
        "id": "RULE-MITRE-C2",
        "description": "Indícios de Command & Control / transferência de ferramentas",
        "mitre_prefixes": ["T1105", "T1071"],
        "weight": 20,
        "severity": "high",
    },
    {
        "id": "RULE-MITRE-DEFENSE-EVASION",
        "description": "Técnica de evasão de defesa (ofuscação, encoding)",
        "mitre_prefixes": ["T1027", "T1140"],
        "weight": 15,
        "severity": "medium",
    },
    {
        "id": "RULE-EXTERNAL-IOC",
        "description": "IOC externo (IP/domínio não privado) presente no caso",
        "mitre_prefixes": [],
        "weight": 10,
        "severity": "medium",
        "kind": "ioc",
    },
    {
        "id": "RULE-PROCESS-NETWORK-CHAIN",
        "description": "Processo suspeito com conexão de rede associada (mesmo PID)",
        "mitre_prefixes": [],
        "weight": 15,
        "severity": "high",
        "kind": "chain",
    },
]

"""
ioc/reputation.py

Checagem de reputação heurística e local — sem chamadas a serviços
externos (VirusTotal, AbuseIPDB, etc.), deliberadamente, para manter
o projeto funcional offline e sem exigir chaves de API. Ao usar a
plataforma em produção, este módulo é o ponto de extensão natural
para integrar feeds de threat intelligence reais.

Por ora, aplica apenas heurísticas estruturais: IP em faixas
reservadas/documentação (RFC 5737, RFC 3849), domínios de exemplo,
etc., para reduzir ruído de falsos positivos em ambientes de
laboratório/teste.
"""

from __future__ import annotations

_DOC_EXAMPLE_TLDS = (".invalid", ".test", ".example")
_DOC_EXAMPLE_DOMAINS = ("example.com", "example.org", "example.net")

# RFC 5737 — blocos reservados para documentação, nunca roteáveis.
_TEST_NET_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")


def check_reputation(ioc_type: str, value: str) -> dict:
    """Retorna um veredito heurístico local para um IOC.

    Níveis: "benign_known" (documentação/exemplo), "unknown" (sem
    informação — requer enriquecimento externo).
    """
    if ioc_type == "ip" and value.startswith(_TEST_NET_PREFIXES):
        return {"verdict": "benign_known", "reason": "Faixa reservada para documentação (RFC 5737)"}

    if ioc_type == "domain":
        if value.endswith(_DOC_EXAMPLE_TLDS) or value in _DOC_EXAMPLE_DOMAINS:
            return {"verdict": "benign_known", "reason": "Domínio reservado para documentação/exemplo"}

    return {
        "verdict": "unknown",
        "reason": "Sem feed de threat intelligence configurado; requer enriquecimento externo.",
    }

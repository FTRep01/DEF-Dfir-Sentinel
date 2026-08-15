"""
ioc/deduplicate.py

Remove IOCs duplicados (mesmo tipo + valor) preservando o registro
de todas as fontes/artefatos onde cada indicador foi encontrado —
informação relevante para a análise de correlação (um IOC visto em
múltiplas fontes é mais significativo que um visto em apenas uma).
"""

from __future__ import annotations

from ioc.normalize import normalize_ioc


def deduplicate(iocs: list[dict]) -> list[dict]:
    merged: dict[tuple[str, str], dict] = {}

    for ioc in iocs:
        ioc_type = ioc["type"]
        value = normalize_ioc(ioc_type, ioc["value"])
        key = (ioc_type, value)

        if key not in merged:
            merged[key] = {
                "type": ioc_type,
                "value": value,
                "sources": set(),
            }
        merged[key]["sources"].add(ioc["source_artifact"])

    result = []
    for entry in merged.values():
        entry["sources"] = sorted(entry["sources"])
        entry["seen_count"] = len(entry["sources"])
        result.append(entry)

    return result

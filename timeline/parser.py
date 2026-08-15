"""
timeline/parser.py

Lê os artefatos brutos coletados (processes.json, network.json) de um
caso e os converte em objetos Event normalizados, aplicando o tagging
MITRE definido em normalizer.py.
"""

from __future__ import annotations

import json
from pathlib import Path

from timeline.normalizer import Event, classify_process


def parse_process_events(processes_json_path: str | Path) -> list[Event]:
    path = Path(processes_json_path)
    if not path.exists():
        return []

    data = json.loads(path.read_text(encoding="utf-8"))
    events = []

    for proc in data.get("processes", []):
        timestamp = proc.get("create_time")
        if not timestamp:
            # Sem timestamp confiável, o evento não pode entrar numa
            # timeline ordenada cronologicamente.
            continue

        mitre, severity = classify_process(proc.get("name"), proc.get("cmdline"))

        events.append(
            Event(
                timestamp=timestamp,
                source="process",
                event_type="process_created",
                description=(
                    f"Processo criado: {proc.get('name')} "
                    f"(pid={proc.get('pid')}, ppid={proc.get('ppid')})"
                ),
                severity=severity,
                mitre=mitre,
                raw=proc,
            )
        )

    return events


def parse_network_events(
    network_json_path: str | Path, collected_at_fallback: str | None = None
) -> list[Event]:
    """Conexões de rede não têm timestamp individual (o SO não expõe
    quando cada conexão foi estabelecida via psutil), então usamos o
    horário da coleta como aproximação e sinalizamos isso em `raw`.
    Isso é uma limitação conhecida e documentada, não um dado inventado.
    """
    path = Path(network_json_path)
    if not path.exists():
        return []

    data = json.loads(path.read_text(encoding="utf-8"))
    collected_at = data.get("collected_at", collected_at_fallback)
    events = []

    for conn in data.get("connections", []):
        if conn.get("state") not in ("ESTABLISHED", "LISTEN"):
            continue

        events.append(
            Event(
                timestamp=collected_at,
                source="network",
                event_type="network_connection",
                description=(
                    f"Conexão {conn.get('state')}: {conn.get('local_address')} "
                    f"-> {conn.get('remote_address')} (pid={conn.get('pid')})"
                ),
                severity="low",
                mitre=[],
                raw={**conn, "timestamp_is_approximate": True},
            )
        )

    return events

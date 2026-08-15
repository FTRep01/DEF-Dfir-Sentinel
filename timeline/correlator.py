"""
timeline/correlator.py

Monta a Super Timeline de um caso: junta os eventos de todas as
fontes disponíveis (processos, rede, e futuramente logs de evento,
sistema de arquivos, autenticação) e ordena cronologicamente.
"""

from __future__ import annotations

from pathlib import Path

from timeline.normalizer import Event
from timeline.parser import parse_process_events, parse_network_events


def build_timeline(case_dir: str | Path) -> list[Event]:
    case_dir = Path(case_dir)

    events: list[Event] = []
    events += parse_process_events(case_dir / "processes" / "processes.json")
    events += parse_network_events(case_dir / "network" / "network.json")

    # Eventos sem timestamp (None) vão para o fim, não quebram o sort.
    events.sort(key=lambda e: e.timestamp or "")

    return events

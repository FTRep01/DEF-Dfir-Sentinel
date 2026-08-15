"""
timeline/exporters.py

Exporta a Super Timeline para formatos consumíveis por análise
posterior: JSON (para o pipeline interno / dashboard) e CSV no
estilo "super timeline" usado por ferramentas como o log2timeline/
plaso, para compatibilidade com fluxos de trabalho DFIR existentes.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

from timeline.normalizer import Event

CSV_FIELDS = ["timestamp", "source", "event_type", "severity", "mitre", "description"]


def export_json(events: list[Event], output_path: str | Path) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    data = {
        "event_count": len(events),
        "events": [e.to_dict() for e in events],
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    return output_path


def export_csv(events: list[Event], output_path: str | Path) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for e in events:
            row = e.to_dict()
            row["mitre"] = ",".join(row["mitre"])
            writer.writerow({k: row[k] for k in CSV_FIELDS})

    return output_path

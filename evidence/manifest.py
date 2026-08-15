"""
evidence/manifest.py

O manifest é o registro estruturado de cada artefato coletado em um
caso: de onde veio, quando foi coletado, tamanho, hash e qual
collector foi responsável. É a base para a verificação de integridade
posterior (evidence/validation.py).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from pathlib import Path

from evidence.hashing import sha256_file


@dataclass
class ManifestEntry:
    artifact: str          # caminho relativo dentro do caso, ex: "processes/2026-08-15/ps.json"
    source: str             # caminho de origem no host investigado
    collection_time: str    # ISO-8601 UTC
    size: int
    sha256: str
    collector: str
    case_id: str


class EvidenceManifest:
    """Mantém a lista de artefatos de um caso e persiste em manifest.json."""

    def __init__(self, case_id: str):
        self.case_id = case_id
        self.entries: list[ManifestEntry] = []

    def add_artifact(
        self,
        artifact_path: str | Path,
        relative_name: str,
        source: str,
        collector: str,
    ) -> ManifestEntry:
        """Registra um artefato já gravado em disco, calculando seu hash
        no momento da coleta.
        """
        artifact_path = Path(artifact_path)
        entry = ManifestEntry(
            artifact=relative_name,
            source=source,
            collection_time=datetime.now(timezone.utc).isoformat(),
            size=artifact_path.stat().st_size,
            sha256=sha256_file(artifact_path),
            collector=collector,
            case_id=self.case_id,
        )
        self.entries.append(entry)
        return entry

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "artifact_count": len(self.entries),
            "artifacts": [asdict(e) for e in self.entries],
        }

    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)

    @classmethod
    def load(cls, path: str | Path) -> "EvidenceManifest":
        path = Path(path)
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        manifest = cls(case_id=data["case_id"])
        manifest.entries = [ManifestEntry(**e) for e in data["artifacts"]]
        return manifest

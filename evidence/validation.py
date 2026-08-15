"""
evidence/validation.py

Verifica a integridade de um caso inteiro: para cada artefato listado
no manifest, recalcula o hash e compara com o valor registrado no
momento da coleta. Usado antes de análise/relatório, e também no
pipeline de CI (workflows/integrity.yml) contra o laboratório de
cenários simulados.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from evidence.hashing import verify_file
from evidence.manifest import EvidenceManifest


@dataclass
class ValidationResult:
    artifact: str
    ok: bool
    expected_sha256: str
    actual_sha256: str | None
    error: str | None = None


def validate_case(case_dir: str | Path) -> list[ValidationResult]:
    """Valida todos os artefatos de um caso a partir do manifest.json."""
    case_dir = Path(case_dir)
    manifest_path = case_dir / "evidence" / "manifest.json"
    manifest = EvidenceManifest.load(manifest_path)

    results: list[ValidationResult] = []
    for entry in manifest.entries:
        artifact_path = case_dir / entry.artifact
        try:
            ok = verify_file(artifact_path, entry.sha256)
            from evidence.hashing import sha256_file
            actual = sha256_file(artifact_path)
            results.append(
                ValidationResult(
                    artifact=entry.artifact,
                    ok=ok,
                    expected_sha256=entry.sha256,
                    actual_sha256=actual,
                )
            )
        except FileNotFoundError as e:
            results.append(
                ValidationResult(
                    artifact=entry.artifact,
                    ok=False,
                    expected_sha256=entry.sha256,
                    actual_sha256=None,
                    error=str(e),
                )
            )
    return results


def all_valid(results: list[ValidationResult]) -> bool:
    return all(r.ok for r in results)

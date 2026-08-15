"""
tests/forensic/test_evidence_integrity.py

Testa o pipeline completo de evidência: coleta -> hashing -> manifest
-> validação. Garante que:

1. Um artefato coletado é corretamente registrado no manifest com o
   hash correspondente ao conteúdo real do arquivo.
2. A validação do caso aponta OK quando o artefato não foi alterado.
3. A validação do caso aponta FALHA quando o artefato é adulterado
   após a coleta (simulando violação de integridade).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from evidence.hashing import sha256_file
from evidence.manifest import EvidenceManifest
from evidence.chain_of_custody import ChainOfCustody
from evidence.validation import validate_case, all_valid


@pytest.fixture
def fake_case(tmp_path: Path) -> Path:
    """Monta um caso mínimo em disco, com um artefato falso coletado."""
    case_id = "CASE-TEST-0001"
    case_dir = tmp_path / case_id
    artifact_dir = case_dir / "processes"
    artifact_dir.mkdir(parents=True)

    artifact_path = artifact_dir / "processes.json"
    artifact_path.write_text(json.dumps({"processes": ["fake"]}), encoding="utf-8")

    manifest = EvidenceManifest(case_id=case_id)
    manifest.add_artifact(
        artifact_path=artifact_path,
        relative_name="processes/processes.json",
        source="/proc (test)",
        collector="collector.processes.linux",
    )
    manifest.save(case_dir / "evidence" / "manifest.json")

    custody = ChainOfCustody(
        case_id=case_id, log_path=case_dir / "evidence" / "chain-of-custody.jsonl"
    )
    custody.record(
        evidence_id="processes/processes.json",
        action="COLLECT",
        operator="test-operator",
        sha256=sha256_file(artifact_path),
    )

    return case_dir


def test_manifest_records_correct_hash(fake_case: Path):
    manifest = EvidenceManifest.load(fake_case / "evidence" / "manifest.json")
    entry = manifest.entries[0]

    actual_hash = sha256_file(fake_case / entry.artifact)
    assert entry.sha256 == actual_hash


def test_validation_passes_when_untouched(fake_case: Path):
    results = validate_case(fake_case)
    assert all_valid(results)
    assert len(results) == 1
    assert results[0].ok is True


def test_validation_fails_when_artifact_tampered(fake_case: Path):
    artifact_path = fake_case / "processes" / "processes.json"
    # Simula adulteração da evidência após a coleta.
    artifact_path.write_text(json.dumps({"processes": ["TAMPERED"]}), encoding="utf-8")

    results = validate_case(fake_case)
    assert not all_valid(results)
    assert results[0].ok is False
    assert results[0].actual_sha256 != results[0].expected_sha256


def test_chain_of_custody_records_collect_action(fake_case: Path):
    custody = ChainOfCustody(
        case_id="CASE-TEST-0001",
        log_path=fake_case / "evidence" / "chain-of-custody.jsonl",
    )
    history = custody.history("processes/processes.json")

    assert len(history) == 1
    assert history[0].action == "COLLECT"
    assert history[0].operator == "test-operator"

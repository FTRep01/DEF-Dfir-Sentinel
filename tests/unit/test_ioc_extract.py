"""
tests/unit/test_ioc_extract.py

Testa a extração de IOCs: deve capturar indicadores reais (IP externo,
hash, domínio) a partir de cmdlines simuladas, e não deve confundir
nomes de arquivo comuns (main.py, config.json) com domínios.
"""

from __future__ import annotations

from ioc.extract import extract_from_text
from ioc.deduplicate import deduplicate


def test_extracts_external_ip_from_cmdline():
    found = extract_from_text("curl http://192.0.2.10/payload.exe")
    assert "192.0.2.10" in found["ip"]


def test_ignores_private_ip_ranges():
    found = extract_from_text("connecting to 10.0.0.5 and 192.168.1.1")
    assert found["ip"] == set()


def test_does_not_misclassify_filenames_as_domains():
    found = extract_from_text("python3 main.py --config config.json")
    assert "main.py" not in found["domain"]
    assert "config.json" not in found["domain"]


def test_does_not_misclassify_office_document_as_domain():
    found = extract_from_text("winword.exe document.docm")
    assert "document.docm" not in found["domain"]


def test_extracts_sha256_hash():
    fake_hash = "a" * 64
    found = extract_from_text(f"sha256: {fake_hash}")
    assert fake_hash in found["sha256"]


def test_deduplicate_merges_same_ioc_from_multiple_sources():
    iocs = [
        {"type": "ip", "value": "192.0.2.10", "source_artifact": "processes/processes.json"},
        {"type": "ip", "value": "192.0.2.10", "source_artifact": "network/network.json"},
    ]
    result = deduplicate(iocs)

    assert len(result) == 1
    assert result[0]["seen_count"] == 2
    assert set(result[0]["sources"]) == {
        "processes/processes.json",
        "network/network.json",
    }

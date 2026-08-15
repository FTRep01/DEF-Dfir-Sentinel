"""
main.py

Ponto de entrada do DFIR Sentinel: cria um caso, executa os
collectors disponíveis, gera o manifest de evidências e registra a
chain of custody de cada artefato coletado.

Uso:
    python main.py --operator "Flaudimar Souza"
"""

from __future__ import annotations

import argparse
import json
import platform
import uuid
from datetime import datetime, timezone
from pathlib import Path

from collector.processes.multi import collect_and_save as collect_processes
from collector.network.multi import collect_and_save as collect_network
from evidence.manifest import EvidenceManifest
from evidence.chain_of_custody import ChainOfCustody
from timeline.correlator import build_timeline
from timeline.exporters import export_json as export_timeline_json, export_csv as export_timeline_csv
from ioc.extract import extract_from_case
from ioc.deduplicate import deduplicate as deduplicate_iocs
from correlation.engine import correlate
from correlation.scoring import compute_risk_score

CASES_ROOT = Path(__file__).parent / "cases"


def generate_case_id() -> str:
    today = datetime.now(timezone.utc).strftime("%Y-%m%d")
    short_id = uuid.uuid4().hex[:4]
    return f"CASE-{today}-{short_id}"


def write_case_metadata(case_dir: Path, case_id: str, operator: str) -> None:
    case_data = {
        "case_id": case_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "operator": operator,
        "host": {
            "hostname": platform.node(),
            "system": platform.system(),
            "release": platform.release(),
        },
        "status": "COLLECTING",
    }
    with open(case_dir / "case.json", "w", encoding="utf-8") as f:
        json.dump(case_data, f, indent=2, ensure_ascii=False)


def run_collection(operator: str) -> Path:
    case_id = generate_case_id()
    case_dir = CASES_ROOT / case_id
    case_dir.mkdir(parents=True, exist_ok=True)

    write_case_metadata(case_dir, case_id, operator)

    manifest = EvidenceManifest(case_id=case_id)
    custody = ChainOfCustody(
        case_id=case_id, log_path=case_dir / "evidence" / "chain-of-custody.jsonl"
    )

    collectors = [
        ("processes", collect_processes, "collector.processes.multi"),
        ("network", collect_network, "collector.network.multi"),
    ]

    for name, collect_fn, collector_id in collectors:
        relative_path = f"{name}/{name}.json"
        output_path = case_dir / relative_path

        print(f"[*] Executando collector: {collector_id}")
        collect_fn(output_path)

        entry = manifest.add_artifact(
            artifact_path=output_path,
            relative_name=relative_path,
            source=f"/proc ({name})",
            collector=collector_id,
        )

        custody.record(
            evidence_id=relative_path,
            action="COLLECT",
            operator=operator,
            sha256=entry.sha256,
            notes=f"Coletado via {collector_id}",
        )

    manifest.save(case_dir / "evidence" / "manifest.json")

    # --- Análise: Super Timeline ---------------------------------------
    print("[*] Construindo Super Timeline...")
    events = build_timeline(case_dir)
    export_timeline_json(events, case_dir / "timeline" / "timeline.json")
    export_timeline_csv(events, case_dir / "timeline" / "timeline.csv")

    # --- Análise: IOC Engine --------------------------------------------
    print("[*] Extraindo IOCs...")
    raw_iocs = extract_from_case(case_dir)
    iocs = deduplicate_iocs(raw_iocs)
    (case_dir / "iocs").mkdir(parents=True, exist_ok=True)
    with open(case_dir / "iocs" / "iocs.json", "w", encoding="utf-8") as f:
        json.dump({"ioc_count": len(iocs), "iocs": iocs}, f, indent=2, ensure_ascii=False)

    # --- Análise: Correlation + Risk Scoring ----------------------------
    print("[*] Correlacionando eventos e calculando risk score...")
    findings = correlate(events, iocs)
    risk = compute_risk_score(findings)

    findings_dir = case_dir / "correlation"
    findings_dir.mkdir(parents=True, exist_ok=True)
    with open(findings_dir / "findings.json", "w", encoding="utf-8") as f:
        json.dump(
            {"finding_count": len(findings), "findings": [fnd.to_dict() for fnd in findings]},
            f, indent=2, ensure_ascii=False,
        )
    with open(findings_dir / "risk_score.json", "w", encoding="utf-8") as f:
        json.dump(risk.to_dict(), f, indent=2, ensure_ascii=False)

    print(f"\n[+] Caso criado: {case_id}")
    print(f"[+] Diretório: {case_dir}")
    print(f"[+] Artefatos coletados: {len(manifest.entries)}")
    print(f"[+] Eventos na timeline: {len(events)}")
    print(f"[+] IOCs únicos: {len(iocs)}")
    print(f"[+] Findings: {len(findings)}")
    print(f"[+] Risk score: {risk.score}/100 ({risk.level})")
    print(f"[+] Manifest: {case_dir / 'evidence' / 'manifest.json'}")
    print(f"[+] Chain of custody: {case_dir / 'evidence' / 'chain-of-custody.jsonl'}")

    return case_dir


def main() -> None:
    parser = argparse.ArgumentParser(
        description="DFIR Sentinel — Incident Response & Forensic Triage Platform"
    )
    parser.add_argument(
        "--operator", required=True, help="Nome do operador responsável pela coleta"
    )
    args = parser.parse_args()

    run_collection(operator=args.operator)


if __name__ == "__main__":
    main()

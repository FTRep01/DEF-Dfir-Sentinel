"""
evidence/chain_of_custody.py

Registra, em log append-only, cada ação realizada sobre uma evidência
(coleta, análise, exportação, etc.), com operador, timestamp e hash.
Isso permite reconstruir integralmente o histórico de manipulação de
um artefato, alinhado às recomendações de rastreabilidade do NIST
SP 800-86.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

Action = Literal["COLLECT", "ANALYZE", "EXPORT", "TRANSFER", "VERIFY"]


@dataclass
class CustodyRecord:
    case_id: str
    evidence_id: str
    action: Action
    operator: str
    timestamp: str
    sha256: str
    notes: str = ""


class ChainOfCustody:
    """Log append-only de eventos de custódia para um caso.

    Cada chamada a `record()` grava imediatamente uma linha JSON no
    arquivo (formato JSON Lines), evitando reescrita do log inteiro e
    reduzindo o risco de perda/corrupção de registros anteriores.
    """

    def __init__(self, case_id: str, log_path: str | Path):
        self.case_id = case_id
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.log_path.exists():
            self.log_path.touch()

    def record(
        self,
        evidence_id: str,
        action: Action,
        operator: str,
        sha256: str,
        notes: str = "",
    ) -> CustodyRecord:
        entry = CustodyRecord(
            case_id=self.case_id,
            evidence_id=evidence_id,
            action=action,
            operator=operator,
            timestamp=datetime.now(timezone.utc).isoformat(),
            sha256=sha256,
            notes=notes,
        )
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(entry), ensure_ascii=False) + "\n")
        return entry

    def history(self, evidence_id: str | None = None) -> list[CustodyRecord]:
        """Retorna o histórico completo, ou filtrado por evidence_id."""
        records: list[CustodyRecord] = []
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                data = json.loads(line)
                if evidence_id is None or data["evidence_id"] == evidence_id:
                    records.append(CustodyRecord(**data))
        return records

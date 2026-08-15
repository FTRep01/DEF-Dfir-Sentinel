"""
collector/processes/multi.py

Collector de processos MULTIPLATAFORMA (Windows, Linux, macOS), usando
psutil como camada de abstração sobre as APIs nativas de cada SO
(/proc no Linux, WMI/NtQuerySystemInformation no Windows, sysctl no
macOS). Isso elimina a necessidade de manter um parser dedicado por
sistema operacional para os campos básicos de triagem.

Cada processo é registrado com seu horário real de criação
(create_time), essencial para reconstruir a Super Timeline.
"""

from __future__ import annotations

import json
import platform
from datetime import datetime, timezone
from pathlib import Path

import psutil


def collect_processes() -> list[dict]:
    """Enumera todos os processos visíveis via psutil, com os campos
    relevantes para triagem forense. Funciona em Windows, Linux e
    macOS sem alteração de código.
    """
    processes = []

    for proc in psutil.process_iter(
        ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]
    ):
        try:
            info = proc.info
            create_time = info.get("create_time")
            processes.append(
                {
                    "pid": info.get("pid"),
                    "ppid": info.get("ppid"),
                    "name": info.get("name"),
                    "exe": info.get("exe"),
                    "cmdline": " ".join(info.get("cmdline") or []),
                    "username": info.get("username"),
                    "create_time": (
                        datetime.fromtimestamp(create_time, tz=timezone.utc).isoformat()
                        if create_time
                        else None
                    ),
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            # Processo pode desaparecer entre a listagem e a leitura de
            # detalhes, ou exigir privilégios que o operador não tem.
            # Isso é esperado em coleta ao vivo e não deve interromper
            # a triagem inteira.
            continue

    return processes


def collect_and_save(output_path: str | Path) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    processes = collect_processes()
    data = {
        "collector": "collector.processes.multi",
        "platform": platform.system(),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "process_count": len(processes),
        "processes": processes,
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    return output_path


if __name__ == "__main__":
    import sys

    out = sys.argv[1] if len(sys.argv) > 1 else "processes.json"
    path = collect_and_save(out)
    print(f"[+] Processos coletados em: {path}")

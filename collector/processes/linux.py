"""
collector/processes/linux.py

Coleta a lista de processos em execução em um host Linux, a partir de
/proc, sem depender de bibliotecas externas (reduz a pegada da
ferramenta no host investigado, um princípio importante em coleta
forense ao vivo).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


def _read_proc_file(pid_dir: Path, filename: str) -> str | None:
    try:
        return (pid_dir / filename).read_text(errors="replace").strip()
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        return None


def _read_cmdline(pid_dir: Path) -> str:
    raw = _read_proc_file(pid_dir, "cmdline")
    if not raw:
        return ""
    return raw.replace("\x00", " ").strip()


def _read_status_field(status_text: str | None, field: str) -> str | None:
    if not status_text:
        return None
    for line in status_text.splitlines():
        if line.startswith(field + ":"):
            return line.split(":", 1)[1].strip()
    return None


def collect_processes() -> list[dict]:
    """Enumera todos os processos visíveis em /proc e retorna uma lista
    de dicts com os campos relevantes para triagem forense.
    """
    proc_root = Path("/proc")
    processes = []

    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue

        pid = int(entry.name)
        status_text = _read_proc_file(entry, "status")
        cmdline = _read_cmdline(entry)

        try:
            exe = str((entry / "exe").resolve())
        except (FileNotFoundError, PermissionError, OSError):
            exe = None

        ppid = _read_status_field(status_text, "PPid")
        name = _read_status_field(status_text, "Name")

        processes.append(
            {
                "pid": pid,
                "ppid": int(ppid) if ppid and ppid.isdigit() else None,
                "name": name,
                "exe": exe,
                "cmdline": cmdline,
            }
        )

    return processes


def collect_and_save(output_path: str | Path) -> Path:
    """Coleta os processos e grava em JSON, retornando o caminho gerado."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    data = {
        "collector": "collector.processes.linux",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "process_count": None,
        "processes": collect_processes(),
    }
    data["process_count"] = len(data["processes"])

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    return output_path


if __name__ == "__main__":
    import sys

    out = sys.argv[1] if len(sys.argv) > 1 else "processes.json"
    path = collect_and_save(out)
    print(f"[+] Processos coletados em: {path}")

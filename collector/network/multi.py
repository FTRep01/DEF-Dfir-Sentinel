"""
collector/network/multi.py

Collector de conexões de rede MULTIPLATAFORMA (Windows, Linux, macOS)
via psutil, cobrindo TCP e UDP, IPv4 e IPv6, com o PID do processo
responsável — o que permite correlação direta com o collector de
processos na Super Timeline e no Correlation Engine.
"""

from __future__ import annotations

import json
import platform
from datetime import datetime, timezone
from pathlib import Path

import psutil


def _addr_to_str(addr) -> str | None:
    if not addr:
        return None
    return f"{addr.ip}:{addr.port}"


def collect_connections() -> list[dict]:
    """Coleta conexões de rede ativas (TCP e UDP) via psutil."""
    connections = []

    try:
        raw_connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        # Em alguns SOs, listar conexões de outros processos requer
        # privilégios elevados. Retorna lista vazia em vez de falhar
        # a coleta inteira — o operador deve rodar com privilégios
        # adequados para triagem completa.
        return connections

    for conn in raw_connections:
        connections.append(
            {
                "fd": conn.fd,
                "family": conn.family.name if hasattr(conn.family, "name") else str(conn.family),
                "type": conn.type.name if hasattr(conn.type, "name") else str(conn.type),
                "local_address": _addr_to_str(conn.laddr),
                "remote_address": _addr_to_str(conn.raddr),
                "state": conn.status,
                "pid": conn.pid,
            }
        )

    return connections


def collect_and_save(output_path: str | Path) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    connections = collect_connections()
    data = {
        "collector": "collector.network.multi",
        "platform": platform.system(),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "connection_count": len(connections),
        "connections": connections,
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    return output_path


if __name__ == "__main__":
    import sys

    out = sys.argv[1] if len(sys.argv) > 1 else "network.json"
    path = collect_and_save(out)
    print(f"[+] Conexões coletadas em: {path}")

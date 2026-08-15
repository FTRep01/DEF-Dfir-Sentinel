"""
collector/network/linux.py

Coleta conexões de rede ativas em um host Linux a partir de
/proc/net/tcp e /proc/net/tcp6, sem dependências externas.

Os valores de endereço/porta em /proc/net/tcp são armazenados em
hexadecimal little-endian; este módulo faz a conversão para um
formato legível (IP:porta) para facilitar análise e correlação
posterior no Correlation Engine.
"""

from __future__ import annotations

import json
import socket
import struct
from datetime import datetime, timezone
from pathlib import Path

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}


def _hex_to_ip_port(hex_addr: str) -> tuple[str, int]:
    ip_hex, port_hex = hex_addr.split(":")
    port = int(port_hex, 16)

    if len(ip_hex) == 8:
        # IPv4: 4 bytes, little-endian
        packed = struct.pack("<L", int(ip_hex, 16))
        ip = socket.inet_ntoa(packed)
    else:
        # IPv6: 16 bytes, little-endian per 32-bit word
        words = [ip_hex[i : i + 8] for i in range(0, 32, 8)]
        packed = b"".join(struct.pack("<L", int(w, 16)) for w in words)
        ip = socket.inet_ntop(socket.AF_INET6, packed)

    return ip, port


def _parse_proc_net_tcp(path: Path) -> list[dict]:
    connections = []
    if not path.exists():
        return connections

    lines = path.read_text().splitlines()[1:]  # pula cabeçalho
    for line in lines:
        fields = line.split()
        if len(fields) < 10:
            continue

        local_addr, local_port = _hex_to_ip_port(fields[1])
        remote_addr, remote_port = _hex_to_ip_port(fields[2])
        state_code = fields[3]
        inode = fields[9]

        connections.append(
            {
                "local_address": local_addr,
                "local_port": local_port,
                "remote_address": remote_addr,
                "remote_port": remote_port,
                "state": TCP_STATES.get(state_code, state_code),
                "inode": inode,
            }
        )
    return connections


def collect_connections() -> list[dict]:
    """Coleta conexões TCP (IPv4 e IPv6) ativas no host."""
    connections = []
    connections += _parse_proc_net_tcp(Path("/proc/net/tcp"))
    connections += _parse_proc_net_tcp(Path("/proc/net/tcp6"))
    return connections


def collect_and_save(output_path: str | Path) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    data = {
        "collector": "collector.network.linux",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "connection_count": None,
        "connections": collect_connections(),
    }
    data["connection_count"] = len(data["connections"])

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    return output_path


if __name__ == "__main__":
    import sys

    out = sys.argv[1] if len(sys.argv) > 1 else "network.json"
    path = collect_and_save(out)
    print(f"[+] Conexões coletadas em: {path}")

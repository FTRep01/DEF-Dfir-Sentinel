"""
ioc/extract.py

Varre os artefatos de um caso (cmdlines de processo, endereços de
rede) em busca de indicadores de comprometimento: IPs, domínios,
hashes e URLs. A extração é feita por regex sobre o texto bruto dos
artefatos, o que a torna independente da fonte específica do dado.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN_RE = re.compile(
    r"\b(?!(?:\d{1,3}\.){3}\d{1,3}\b)"  # evita casar IPs como domínio
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}\b"
)
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>]+", re.I)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")

# Extensões de arquivo comuns que o DOMAIN_RE bateria erroneamente
# como se fossem TLDs (ex: "config.json" -> domínio "json"). Isso é
# uma limitação conhecida de regex simples de domínio; um extrator de
# produção usaria uma lista de TLDs válidos (IANA) em vez de uma
# blocklist de extensões, mas a blocklist já elimina o ruído mais
# comum vindo de cmdlines e caminhos de arquivo.
_FILE_EXTENSIONS = {
    "py", "pyc", "json", "jsonl", "txt", "log", "csv", "yaml", "yml",
    "ini", "conf", "cfg", "sh", "ps1", "bat", "md", "lock", "db",
    "sql", "toml", "xml", "html", "zip", "tar", "gz", "exe", "dll",
    "so", "dylib", "cnf", "env", "bak",
    # documentos de escritório e formatos comumente vistos em cmdline
    # (ex: processo abrindo um anexo) — não são domínios.
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx",
    "pdf", "rtf", "lnk", "msi", "vbs", "js", "jar", "scr", "hta",
}

# IPs privados/reservados (RFC 1918 + loopback + link-local) não são
# indicadores úteis de comprometimento externo — são ruído esperado
# em qualquer host. Filtrados na extração para reduzir falsos positivos.
_PRIVATE_PREFIXES = ("10.", "127.", "169.254.", "0.")
_PRIVATE_172_RANGE = range(16, 32)


def _is_private_ip(ip: str) -> bool:
    if ip.startswith(_PRIVATE_PREFIXES) or ip.startswith("192.168."):
        return True
    if ip.startswith("172."):
        try:
            second_octet = int(ip.split(".")[1])
            return second_octet in _PRIVATE_172_RANGE
        except (IndexError, ValueError):
            return False
    return False


def extract_from_text(text: str) -> dict[str, set[str]]:
    """Extrai todos os tipos de IOC de um bloco de texto."""
    ips = {ip for ip in IPV4_RE.findall(text) if not _is_private_ip(ip)}
    urls = set(URL_RE.findall(text))
    sha256s = set(SHA256_RE.findall(text))
    sha1s = set(SHA1_RE.findall(text)) - sha256s
    md5s = set(MD5_RE.findall(text)) - sha256s - sha1s
    domains = {
        d for d in DOMAIN_RE.findall(text)
        if not any(d in u for u in urls)
        and d.rsplit(".", 1)[-1].lower() not in _FILE_EXTENSIONS
    }

    return {
        "ip": ips,
        "domain": domains,
        "url": urls,
        "sha256": sha256s,
        "sha1": sha1s,
        "md5": md5s,
    }


def _extract_from_processes(processes_json_path: Path, case_dir: Path) -> list[dict]:
    """Extrai IOCs apenas dos campos que representam comportamento real
    do processo (cmdline, exe) — nunca dos metadados do próprio
    collector (nome do módulo, arquivo de coleta, etc.), que ficariam
    misturados se varrêssemos o JSON inteiro como texto bruto.
    """
    if not processes_json_path.exists():
        return []

    data = json.loads(processes_json_path.read_text(encoding="utf-8"))
    relative = str(processes_json_path.relative_to(case_dir))
    iocs = []

    for proc in data.get("processes", []):
        text = f"{proc.get('exe') or ''} {proc.get('cmdline') or ''}"
        found = extract_from_text(text)
        for ioc_type, values in found.items():
            for value in values:
                iocs.append({"type": ioc_type, "value": value, "source_artifact": relative})

    return iocs


def _extract_from_network(network_json_path: Path, case_dir: Path) -> list[dict]:
    """Extrai IOCs apenas do endereço remoto de cada conexão — o
    endereço local e o PID não são indicadores, e o restante dos
    metadados do artefato (nome do collector, plataforma) não deve
    ser tratado como dado observado no host.
    """
    if not network_json_path.exists():
        return []

    data = json.loads(network_json_path.read_text(encoding="utf-8"))
    relative = str(network_json_path.relative_to(case_dir))
    iocs = []

    for conn in data.get("connections", []):
        remote = conn.get("remote_address") or ""
        found = extract_from_text(remote)
        for ioc_type, values in found.items():
            for value in values:
                iocs.append({"type": ioc_type, "value": value, "source_artifact": relative})

    return iocs


def extract_from_case(case_dir: str | Path) -> list[dict]:
    """Varre os artefatos coletados de um caso e retorna uma lista de
    IOCs no formato: {"type": ..., "value": ..., "source_artifact": ...}

    Importante: a extração é feita a partir de campos estruturados
    específicos (cmdline/exe para processos, endereço remoto para
    rede), não do arquivo JSON inteiro como texto — isso evita capturar
    metadados do próprio collector (nomes de módulo, caminhos de
    arquivo) como se fossem indicadores observados no host.
    """
    case_dir = Path(case_dir)
    iocs: list[dict] = []

    iocs += _extract_from_processes(case_dir / "processes" / "processes.json", case_dir)
    iocs += _extract_from_network(case_dir / "network" / "network.json", case_dir)

    return iocs

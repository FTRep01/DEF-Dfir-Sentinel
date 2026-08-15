"""
ioc/normalize.py

Normaliza o formato de IOCs extraídos: caixa baixa em domínios/hashes,
remoção de porta em endereços IP, e defang opcional (transformar
"http://" em "hxxp://") para relatórios que serão compartilhados
externamente sem risco de clique acidental.
"""

from __future__ import annotations


def normalize_ioc(ioc_type: str, value: str) -> str:
    value = value.strip()

    if ioc_type in ("sha256", "sha1", "md5", "domain"):
        value = value.lower()

    if ioc_type == "ip" and ":" in value:
        value = value.split(":")[0]

    return value


def defang(value: str) -> str:
    """Neutraliza um IOC para uso seguro em relatórios/documentação."""
    return (
        value.replace("http://", "hxxp://")
        .replace("https://", "hxxps://")
        .replace(".", "[.]")
    )

"""
evidence/hashing.py

Funções responsáveis por calcular hashes criptográficos de artefatos
coletados durante a triagem forense. SHA-256 é o algoritmo padrão do
projeto para garantir integridade e permitir verificação posterior.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

CHUNK_SIZE = 65536  # 64KB


def sha256_file(path: str | Path) -> str:
    """Calcula o hash SHA-256 de um arquivo em disco, lendo em chunks
    para suportar arquivos grandes sem estourar memória.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Arquivo não encontrado: {path}")

    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            hasher.update(chunk)
    return hasher.hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Calcula o hash SHA-256 de dados em memória (útil para artefatos
    gerados dinamicamente, como saída de comandos de coleta).
    """
    return hashlib.sha256(data).hexdigest()


def verify_file(path: str | Path, expected_sha256: str) -> bool:
    """Recalcula o hash de um arquivo e compara com o hash esperado
    registrado no manifest. Usado para checagem de integridade.
    """
    actual = sha256_file(path)
    return actual.lower() == expected_sha256.lower()

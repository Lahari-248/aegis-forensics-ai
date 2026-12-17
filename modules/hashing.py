"""Cryptographic SHA-256 hashing utilities for digital evidence preservation and verification."""

import hashlib
from pathlib import Path

CHUNK_SIZE = 65536


def calculate_sha256_file(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a file using streaming reads."""
    sha256 = hashlib.sha256()
    with Path(file_path).open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            sha256.update(chunk)
    return sha256.hexdigest()


def calculate_sha256_bytes(data: bytes) -> str:
    """Compute SHA-256 hex digest for raw bytes."""
    return hashlib.sha256(data).hexdigest()


def calculate_sha256_text(text: str) -> str:
    """Compute SHA-256 hex digest for UTF-8 encoded text (e.g., submitted URL evidence)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

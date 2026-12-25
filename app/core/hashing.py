"""Cryptographic hashing for evidence integrity.

SHA-256 is the integrity hash of record.  MD5 is computed only for
compatibility with legacy tooling and IOC lookups - it is never used to prove
integrity, because it is not collision resistant.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Optional

CHUNK_SIZE = 1024 * 1024  # 1 MiB - keeps memory flat on large images


@dataclass(frozen=True)
class FileHashes:
    """Hash set for a single file."""

    sha256: str
    md5: str
    sha1: str
    size_bytes: int

    def as_dict(self) -> Dict[str, object]:
        return {
            "sha256": self.sha256,
            "md5": self.md5,
            "sha1": self.sha1,
            "size_bytes": self.size_bytes,
        }


def hash_file(path: Path, algorithms: Optional[Iterable[str]] = None) -> FileHashes:
    """Stream a file once and return SHA-256, MD5, SHA-1 and its size.

    Raises ``FileNotFoundError`` when the path does not exist.
    """
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Cannot hash '{file_path}': not a regular file")

    sha256 = hashlib.sha256()
    md5 = hashlib.md5()  # noqa: S324 - identification only, not integrity
    sha1 = hashlib.sha1()  # noqa: S324 - identification only, not integrity
    size = 0

    with open(file_path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            size += len(chunk)
            sha256.update(chunk)
            md5.update(chunk)
            sha1.update(chunk)

    return FileHashes(sha256.hexdigest(), md5.hexdigest(), sha1.hexdigest(), size)


def hash_bytes(data: bytes) -> FileHashes:
    """Hash an in-memory buffer (used for uploads before they touch disk)."""
    return FileHashes(
        hashlib.sha256(data).hexdigest(),
        hashlib.md5(data).hexdigest(),  # noqa: S324
        hashlib.sha1(data).hexdigest(),  # noqa: S324
        len(data),
    )


def sha256_file(path: Path) -> str:
    """Convenience wrapper returning only the SHA-256 digest."""
    return hash_file(path).sha256


def verify_file(path: Path, expected_sha256: str) -> bool:
    """Constant-time comparison of a file's SHA-256 against a baseline."""
    import hmac

    try:
        actual = sha256_file(path)
    except FileNotFoundError:
        return False
    return hmac.compare_digest(actual.lower(), (expected_sha256 or "").lower())

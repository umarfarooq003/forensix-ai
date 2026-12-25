"""Tests for evidence hashing and integrity verification."""
from __future__ import annotations

import hashlib

import pytest

from app.core.hashing import hash_bytes, hash_file, sha256_file, verify_file


def test_hash_bytes_matches_hashlib():
    """Hashes computed in memory match the reference implementation."""
    data = b"forensix integrity test"
    result = hash_bytes(data)
    assert result.sha256 == hashlib.sha256(data).hexdigest()
    assert result.md5 == hashlib.md5(data).hexdigest()
    assert result.sha1 == hashlib.sha1(data).hexdigest()
    assert result.size_bytes == len(data)


def test_hash_file_streams_large_content(tmp_path):
    """Streaming a multi-chunk file produces the same digest as one-shot hashing."""
    path = tmp_path / "large.bin"
    payload = b"A" * (3 * 1024 * 1024 + 17)
    path.write_bytes(payload)
    result = hash_file(path)
    assert result.sha256 == hashlib.sha256(payload).hexdigest()
    assert result.size_bytes == len(payload)


def test_hash_file_missing_file_raises(tmp_path):
    """Hashing a path that does not exist fails loudly."""
    with pytest.raises(FileNotFoundError):
        hash_file(tmp_path / "does-not-exist.log")


def test_verify_file_detects_modification(tmp_path):
    """A single changed byte breaks verification."""
    path = tmp_path / "evidence.log"
    path.write_text("original content")
    baseline = sha256_file(path)
    assert verify_file(path, baseline) is True

    path.write_text("modified content")
    assert verify_file(path, baseline) is False


def test_verify_file_is_case_insensitive(tmp_path):
    """Hash comparison ignores digest letter case."""
    path = tmp_path / "evidence.log"
    path.write_text("content")
    baseline = sha256_file(path)
    assert verify_file(path, baseline.upper()) is True


def test_as_dict_contains_all_algorithms():
    """The serialised form exposes every algorithm and the size."""
    payload = hash_bytes(b"x").as_dict()
    assert set(payload) == {"sha256", "md5", "sha1", "size_bytes"}

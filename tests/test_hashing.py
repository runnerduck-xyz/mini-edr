"""Tests for cached executable hashing."""

from __future__ import annotations

import hashlib
from pathlib import Path

from agent import hashing


def test_hash_file_cached_and_cache_key(tmp_path: Path) -> None:
    hashing.clear_cache()
    target = tmp_path / "prog"
    target.write_bytes(b"hello")
    expected = hashlib.sha256(b"hello").hexdigest()

    assert hashing.hash_file_cached(str(target)) == expected
    assert str(target) in {key[0] for key in hashing._cache}

    target.write_bytes(b"hello world")
    assert hashing.hash_file_cached(str(target)) == hashlib.sha256(b"hello world").hexdigest()


def test_missing_unreadable_and_oversized_return_none(tmp_path: Path, monkeypatch) -> None:
    hashing.clear_cache()
    assert hashing.hash_file_cached(None) is None
    assert hashing.hash_file_cached(str(tmp_path / "missing")) is None

    big = tmp_path / "big"
    big.write_bytes(b"x" * 100)
    monkeypatch.setattr(hashing, "MAX_HASH_BYTES", 10)
    assert hashing.hash_file_cached(str(big)) is None


def test_directory_returns_none(tmp_path: Path) -> None:
    assert hashing.hash_file_cached(str(tmp_path)) is None

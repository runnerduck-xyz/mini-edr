"""sha256 of executable files, cached by (path, mtime_ns, size).

Hashing a binary on every exec is too slow (Firefox, JVM... are 50+ MB). Files over
MAX_HASH_BYTES or unreadable return None: the field is optional and a missing hash must
never break telemetry. The cache lives in-process; keying it on mtime and size means an
upgraded binary at the same path is re-hashed.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

MAX_HASH_BYTES = 100 * 1024 * 1024  # 100 MB

_cache: dict[tuple[str, int, int], str] = {}


def hash_file_cached(path: str | None) -> str | None:
    """Return sha256 hex digest, or None if missing/unreadable/too large."""
    if not path:
        return None
    try:
        stat = os.stat(path)
    except OSError:
        return None
    if not os.path.isfile(path) or stat.st_size > MAX_HASH_BYTES:
        return None
    key = (str(path), stat.st_mtime_ns, stat.st_size)
    cached = _cache.get(key)
    if cached is not None:
        return cached
    try:
        digest = hashlib.sha256()
        with Path(path).open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return None
    value = digest.hexdigest()
    _cache[key] = value
    return value


def clear_cache() -> None:
    _cache.clear()

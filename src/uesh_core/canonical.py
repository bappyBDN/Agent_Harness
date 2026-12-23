"""Canonical serialisation and hashing so identical snapshots give identical bytes."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json(data: Any) -> str:
    """Deterministic JSON: sorted keys, compact separators, UTF-8, trailing newline."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"


def pretty_json(data: Any) -> str:
    """Deterministic but human-readable JSON for generated artifacts."""
    return json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def normalize_text(text: str) -> str:
    """LF line endings, no trailing whitespace on lines, exactly one final newline."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n".join(line.rstrip() for line in lines).strip("\n") + "\n"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def content_hash(data: Any) -> str:
    """Hash of the canonical JSON form of a structure (used for approval binding)."""
    return sha256_text(canonical_json(data))

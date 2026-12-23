"""Section-aware Markdown chunking shared by the API index and the local harness index."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

MAX_CHUNK = 2000

def chunk_markdown(content: str) -> list[dict[str, Any]]:
    """Split on headings outside code fences; keep code blocks intact; bound chunk size."""
    sections: list[tuple[str, list[str]]] = [("", [])]
    in_fence = False
    for line in content.replace("\r\n", "\n").split("\n"):
        if line.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
        m = None if in_fence else re.match(r"^(#{1,4})\s+(.+?)\s*#*\s*$", line)
        if m:
            sections.append((m.group(2)[:300], [line]))
        else:
            sections[-1][1].append(line)
    chunks: list[dict[str, Any]] = []
    for s_index, (heading, lines) in enumerate(sections):
        body = "\n".join(lines).strip()
        if not body:
            continue
        for part in _split_bounded(body):
            chunks.append({"heading": heading, "text": part, "source_location": f"section {s_index}"})
    for i, c in enumerate(chunks):
        c["ordinal"] = i
    return chunks


def _split_bounded(body: str) -> list[str]:
    if len(body) <= MAX_CHUNK:
        return [body]
    parts, current, in_fence = [], "", False
    for para in re.split(r"(\n\s*\n)", body):
        if para.count("```") % 2 == 1:
            in_fence = not in_fence
        if len(current) + len(para) > MAX_CHUNK and current and not in_fence:
            parts.append(current.strip())
            current = ""
        current += para
    if current.strip():
        parts.append(current.strip())
    # hard cap (a single enormous paragraph/code block)
    out = []
    for p in parts:
        out.extend(p[i:i + MAX_CHUNK * 2] for i in range(0, len(p), MAX_CHUNK * 2))
    return out


def normalise_search(textval: str) -> str:
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", textval).lower())

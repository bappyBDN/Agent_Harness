"""Knowledge base: chunking, indexing, search, and untrusted import parsing."""

from __future__ import annotations

import csv
import io
import json
import re
import stat
import unicodedata
import zipfile
from dataclasses import dataclass
from typing import Any

import yaml
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from uesh_core.chunking import MAX_CHUNK, chunk_markdown, normalise_search  # noqa: F401

from ..models import KnowledgeChunk, KnowledgeDocument, KnowledgeDocumentVersion

MAX_DOC_CHARS = 500_000


def reindex(db: Session, version: KnowledgeDocumentVersion) -> int:
    """Idempotently rebuild chunks for one version."""
    version.chunks.clear()
    db.flush()
    try:
        chunks = chunk_markdown(version.content)
        for c in chunks:
            version.chunks.append(KnowledgeChunk(
                ordinal=c["ordinal"], heading=c["heading"], text=c["text"],
                search_text=normalise_search(f"{version.title} {c['heading']} {c['text']}"),
                source_location=c["source_location"]))
        version.index_status = "indexed"
        return len(chunks)
    except Exception:  # pragma: no cover - indexing must report, not crash the request
        version.index_status = "failed"
        raise


# --------------------------------------------------------------------------- search


def _terms(q: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9][a-z0-9_\-]{1,40}", normalise_search(q))][:10]


def is_restricted(v) -> bool:
    """A version is restricted if it is labelled so, or if its collection is restricted."""
    return v.confidentiality == "restricted" or v.document.collection.access_scope == "restricted"


def searchable_version_ids(db: Session, include_drafts: bool, include_restricted: bool = False) -> list:
    """Latest approved version per document, plus the latest draft if requested; restricted ones only if allowed."""
    ids = []
    for doc in db.execute(select(KnowledgeDocument).where(KnowledgeDocument.lifecycle == "active")).scalars():
        candidates = []
        approved = [v for v in doc.versions if v.state == "approved"]
        if approved:
            candidates.append(max(approved, key=lambda v: v.version_no))
        if include_drafts:
            open_v = [v for v in doc.versions if v.state != "approved"]
            if open_v:
                candidates.append(max(open_v, key=lambda v: v.version_no))
        ids += [v.id for v in candidates if include_restricted or not is_restricted(v)]
    return ids


def search(db: Session, q: str, *, include_drafts: bool, collection: str | None = None,
           limit: int = 20, include_restricted: bool = False) -> list[dict[str, Any]]:
    terms = _terms(q)
    if not terms:
        return []
    version_ids = searchable_version_ids(db, include_drafts, include_restricted)
    if not version_ids:
        return []
    stmt = (select(KnowledgeChunk, KnowledgeDocumentVersion)
            .join(KnowledgeDocumentVersion, KnowledgeChunk.document_version_id == KnowledgeDocumentVersion.id)
            .where(KnowledgeChunk.document_version_id.in_(version_ids)))
    if collection:
        from ..models import KnowledgeCollection
        stmt = stmt.join(KnowledgeDocument).join(KnowledgeCollection).where(KnowledgeCollection.key == collection)
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        tsq = func.plainto_tsquery("english", " ".join(terms))
        vec = func.to_tsvector("english", KnowledgeChunk.search_text)
        rank = func.ts_rank(vec, tsq)
        rows = db.execute(stmt.add_columns(rank).where(vec.op("@@")(tsq)).order_by(rank.desc()).limit(limit)).all()
        scored = [(r[0], r[1], float(r[2])) for r in rows]
    else:
        for t in terms:
            stmt = stmt.where(KnowledgeChunk.search_text.contains(t))
        rows = db.execute(stmt.limit(500)).all()
        scored = sorted(((c, v, float(sum(c.search_text.count(t) for t in terms))) for c, v in rows),
                        key=lambda x: -x[2])[:limit]
    results = []
    for chunk, ver, score in scored:
        idx = chunk.text.lower().find(terms[0])
        start = max(0, idx - 120) if idx >= 0 else 0
        results.append({
            "document_id": ver.document.public_id, "version": ver.version_no, "state": ver.state,
            "title": ver.title, "heading": chunk.heading, "source_location": chunk.source_location,
            "excerpt": chunk.text[start:start + 400], "score": round(score, 4),
        })
    return results


# --------------------------------------------------------------------------- import safety

_FLAG_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("hidden_unicode", re.compile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\u00ad]")),
    ("html_comment", re.compile(r"<!--.*?-->", re.S)),
    ("active_html", re.compile(r"<\s*(script|iframe|object|embed|form|style|link|meta)\b|\son\w+\s*=", re.I)),
    ("dangerous_url", re.compile(r"(javascript|vbscript|data)\s*:", re.I)),
    ("prompt_injection_phrase", re.compile(
        r"ignore (all |any )?(previous|prior|above) (instructions|rules)|disregard (the |all )?(previous |prior )?"
        r"instructions|you are now (in )?(developer|dan|jailbreak)|reveal (your|the) system prompt", re.I)),
    ("pipe_to_shell", re.compile(r"(curl|wget|iwr|invoke-webrequest)[^\n|]{0,200}\|\s*(ba|z)?sh\b|"
                                 r"invoke-expression|\biex\s*\(", re.I)),
]


def scan_flags(content: str) -> list[str]:
    """Reviewer-visible warnings. Content is kept verbatim (never silently rewritten)."""
    return [name for name, pat in _FLAG_PATTERNS if pat.search(content)]


@dataclass
class ParsedItem:
    data: dict[str, Any]
    errors: list[str]
    flags: list[str]
    origin: str


def _decode(raw: bytes, name: str) -> str:
    if b"\x00" in raw:
        raise ValueError(f"{name}: binary content is not allowed")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{name}: file must be UTF-8 text") from exc


def _slug_id(name: str) -> str:
    base = re.sub(r"\.(md|txt|markdown)$", "", name.rsplit("/", 1)[-1], flags=re.I)
    slug = re.sub(r"[^A-Z0-9]+", "-", base.upper()).strip("-")[:40] or "DOC"
    return f"KB-{slug}"


def _doc_from_text(name: str, body: str) -> dict[str, Any]:
    m = re.search(r"^#\s+(.+)$", body, re.M)
    return {"public_id": _slug_id(name), "title": (m.group(1).strip() if m else name)[:300], "content": body,
            "source_path": name}


DOC_FIELDS = {"public_id", "title", "collection", "content", "source_url", "source_path", "source_commit",
              "license", "attribution", "tags", "confidentiality"}


def _validate_doc(d: dict[str, Any]) -> list[str]:
    from uesh_core.schema import DOC_ID_RE

    errors = []
    unknown = set(d) - DOC_FIELDS
    if unknown:
        errors.append(f"unknown fields: {', '.join(sorted(unknown))}")
    if not isinstance(d.get("public_id"), str) or not DOC_ID_RE.match(d.get("public_id", "")):
        errors.append("public_id must look like KB-SECRETS or KB-OWASP-XSS")
    if not isinstance(d.get("title"), str) or not d["title"].strip():
        errors.append("title is required")
    content = d.get("content")
    if not isinstance(content, str) or not content.strip():
        errors.append("content is required")
    elif len(content) > MAX_DOC_CHARS:
        errors.append(f"content longer than {MAX_DOC_CHARS} characters")
    url = d.get("source_url", "")
    if url and (not isinstance(url, str) or not url.startswith("https://")):
        errors.append("source_url must be https://")
    if not d.get("license"):
        errors.append("license (SPDX id) is required; use LicenseRef-Internal for original content")
    elif str(d.get("license", "")).upper().startswith("CC-BY") and not d.get("attribution"):
        errors.append("Creative Commons BY content requires attribution text")
    if "tags" in d and not (isinstance(d["tags"], list) and all(isinstance(t, str) for t in d["tags"])):
        errors.append("tags must be a list of strings")
    # the same limits the editor applies (an import must not be a way around them; over-long values would also
    # fail at the database with a 500 on PostgreSQL)
    limits = {"title": 300, "source_url": 500, "source_path": 500, "license": 80, "attribution": 2000}
    for field, most in limits.items():
        if isinstance(d.get(field), str) and len(d[field]) > most:
            errors.append(f"{field} longer than {most} characters")
    if isinstance(d.get("tags"), list) and (len(d["tags"]) > 30 or any(len(t) > 60 for t in d["tags"]
                                                                       if isinstance(t, str))):
        errors.append("at most 30 tags of up to 60 characters")
    commit = d.get("source_commit", "")
    if commit and not (isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{1,64}", commit)):
        errors.append("source_commit must be a lowercase hex commit id")
    if d.get("confidentiality", "internal") not in ("public", "internal", "restricted"):
        errors.append("confidentiality must be public, internal or restricted")
    return errors


def load_yaml(text: str) -> Any:
    """yaml.safe_load, but anchors and aliases are refused: a few hundred bytes of nested aliases expand to
    gigabytes (a "billion laughs" document). The event scan builds no objects, so it is cheap."""
    for event in yaml.parse(text, Loader=yaml.SafeLoader):
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
            raise yaml.YAMLError("YAML anchors and aliases are not allowed in imports")
    return yaml.safe_load(text)


def _safe_zip_entries(raw: bytes, max_entries: int, max_total: int) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise ValueError(f"archive has {len(infos)} entries; maximum is {max_entries}")
        total = 0
        for info in infos:
            name = info.filename
            if info.is_dir():
                continue
            if name.startswith(("/", "\\")) or ".." in re.split(r"[/\\]", name) or re.match(r"^[A-Za-z]:", name):
                raise ValueError(f"unsafe path in archive: {name}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise ValueError(f"symlinks are not allowed in archives: {name}")
            if not re.search(r"\.(md|markdown|txt)$", name, re.I):
                raise ValueError(f"unsupported file in archive (only .md/.txt): {name}")
            if info.compress_size and info.file_size / info.compress_size > 100:
                raise ValueError(f"suspicious compression ratio for {name}")
            total += info.file_size
            if total > max_total:
                raise ValueError("archive uncompressed size exceeds the limit")
            with zf.open(info) as fh:
                data = fh.read(max_total + 1)
            if len(data) != info.file_size:
                raise ValueError(f"archive entry size mismatch: {name}")
            out.append((name, data))
    return out


def parse_documents(filename: str, raw: bytes, *, max_entries: int, max_total: int,
                    default_collection: str) -> list[ParsedItem]:
    lower = filename.lower()
    docs: list[tuple[dict[str, Any], str]] = []
    if lower.endswith((".md", ".markdown", ".txt")):
        docs.append((_doc_from_text(filename, _decode(raw, filename)), filename))
    elif lower.endswith(".json"):
        data = json.loads(_decode(raw, filename))
        items = data.get("documents") if isinstance(data, dict) else None
        if not isinstance(items, list):
            raise ValueError('JSON must be an object: {"documents": [...]}')
        docs.extend((d if isinstance(d, dict) else {"_invalid": d}, f"documents[{i}]") for i, d in enumerate(items))
    elif lower.endswith(".csv"):
        csv.field_size_limit(MAX_DOC_CHARS + 10)
        reader = csv.DictReader(io.StringIO(_decode(raw, filename)))
        for i, row in enumerate(reader):
            row = {k: v for k, v in row.items() if k and v not in (None, "")}
            if "tags" in row:
                row["tags"] = [t.strip() for t in row["tags"].split(";") if t.strip()]
            docs.append((row, f"row {i + 2}"))
    elif lower.endswith(".zip"):
        for name, data in _safe_zip_entries(raw, max_entries, max_total):
            docs.append((_doc_from_text(name, _decode(data, name)), name))
    else:
        raise ValueError("unsupported file type; use .md, .txt, .json, .csv or .zip")

    out = []
    for d, origin in docs:
        if "_invalid" in d:
            out.append(ParsedItem({}, ["item must be an object"], [], origin))
            continue
        d.setdefault("collection", default_collection)
        errors = _validate_doc(d)
        out.append(ParsedItem(d, errors, scan_flags(d.get("content", "") or ""), origin))
    return out


def parse_rules(filename: str, raw: bytes) -> list[ParsedItem]:
    from pydantic import ValidationError

    from uesh_core.schema import RuleArtifact

    body = _decode(raw, filename)
    lower = filename.lower()
    if lower.endswith(".json"):
        data = json.loads(body)
    elif lower.endswith((".yaml", ".yml")):
        data = load_yaml(body)  # safe_load, aliases refused
    else:
        raise ValueError("rule imports must be .json, .yaml or .yml")
    items = data.get("rules") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError('expected a list of rules or {"rules": [...]}')
    out = []
    for i, r in enumerate(items):
        origin = f"rules[{i}]"
        if not isinstance(r, dict):
            out.append(ParsedItem({}, ["rule must be an object"], [], origin))
            continue
        r = {k: v for k, v in r.items() if k not in ("version", "content_hash", "schema_version", "guides")}
        errors: list[str] = []
        try:
            RuleArtifact.model_validate({**r, "version": 1})
        except ValidationError as exc:
            errors = [f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()]
        flags = scan_flags(" ".join(str(r.get(k, "")) for k in ("short_directive", "guide_markdown", "rationale")))
        out.append(ParsedItem(r, errors, flags, origin))
    return out


def ensure_pg_search_index(db: Session) -> None:  # pragma: no cover - PostgreSQL only
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("CREATE INDEX IF NOT EXISTS ix_chunks_fts ON knowledge_chunks "
                        "USING gin (to_tsvector('english', search_text))"))

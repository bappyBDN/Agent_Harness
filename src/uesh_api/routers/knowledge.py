from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, File, Form, Query, Response, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from uesh_core.canonical import sha256_bytes, sha256_text
from uesh_core.schema import DOC_ID_RE

from ..config import Settings, get_settings
from ..db import get_db
from ..deps import Actor, log, require
from ..errors import ApiError, conflict, invalid, not_found
from ..models import (
    ImportBatch,
    KnowledgeCollection,
    KnowledgeDocument,
    KnowledgeDocumentVersion,
    Rule,
    RuleCategory,
    RuleKnowledgeLink,
    RuleVersion,
    User,
)
from ..services import knowledge as kb
from ..services import lifecycle
from ..services.artifacts import document_hash
from .common import In, Page, approval_history, like_escape, created, parse_uuid, user_label, version_or_404

router = APIRouter()

DOC_FIELDS = ("title", "content", "tags", "source_url", "source_path", "source_commit", "license", "attribution",
              "confidentiality")


class CollectionIn(In):
    key: str = Field(pattern=r"^[a-z0-9][a-z0-9\-]{1,63}$")
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=1000)
    access_scope: Literal["internal", "restricted"] = "internal"


class DocContentIn(In):
    title: str = Field(min_length=1, max_length=300)
    content: str = Field(min_length=1, max_length=kb.MAX_DOC_CHARS)
    tags: list[str] = Field(default_factory=list, max_length=30)
    source_url: str = Field(default="", max_length=500, pattern=r"^(https://.*)?$")
    source_path: str = Field(default="", max_length=500)
    source_commit: str = Field(default="", max_length=64, pattern=r"^[0-9a-f]{0,64}$")
    license: str = Field(min_length=2, max_length=80)
    attribution: str = Field(default="", max_length=2000)
    confidentiality: Literal["public", "internal", "restricted"] = "internal"
    change_reason: str = Field(default="", max_length=2000)


class DocCreateIn(DocContentIn):
    public_id: str
    collection: str


class DocPatchIn(DocContentIn):
    revision: int


class SubmitIn(In):
    revision: int


class ReviewIn(In):
    decision: Literal["approved", "rejected"]
    content_hash: str
    note: str = Field(default="", max_length=2000)


class NewVersionIn(In):
    from_version: int | None = None
    change_reason: str = Field(min_length=3, max_length=2000)


class SearchIn(In):
    q: str = Field(min_length=2, max_length=200)
    collection: str | None = None
    include_drafts: bool = False
    limit: int = Field(default=20, ge=1, le=50)


def _check_license(body: DocContentIn) -> None:
    if body.license.upper().startswith("CC-BY") and not body.attribution.strip():
        raise invalid("Creative Commons BY content requires attribution text",
                      [{"loc": "attribution", "msg": "required for " + body.license}])


def _doc(db: Session, public_id: str) -> KnowledgeDocument:
    doc = db.execute(select(KnowledgeDocument).where(KnowledgeDocument.public_id == public_id)).scalar_one_or_none()
    if doc is None:
        raise not_found("document")
    return doc


def _collection(db: Session, key: str) -> KnowledgeCollection:
    col = db.execute(select(KnowledgeCollection).where(KnowledgeCollection.key == key)).scalar_one_or_none()
    if col is None:
        raise invalid("Unknown collection", [{"loc": "collection", "msg": key}])
    return col


def doc_version_summary(v: KnowledgeDocumentVersion) -> dict[str, Any]:
    return {"id": str(v.id), "version": v.version_no, "state": v.state, "title": v.title, "revision": v.revision,
            "license": v.license, "content_hash": v.content_hash, "index_status": v.index_status,
            "import_flags": v.import_flags or [], "updated_at": v.updated_at}


def doc_out(d: KnowledgeDocument) -> dict[str, Any]:
    approved = lifecycle.latest_approved(d.versions)
    return {"id": str(d.id), "public_id": d.public_id, "collection": d.collection.key, "lifecycle": d.lifecycle,
            "latest": doc_version_summary(d.versions[-1]) if d.versions else None,
            "approved_version": approved.version_no if approved else None,
            "versions": [doc_version_summary(v) for v in d.versions], "updated_at": d.updated_at}


def can_read_restricted(actor: Actor | None) -> bool:
    """Restricted text is for the people who write or review knowledge, not every reader (auditors included)."""
    return actor is not None and (actor.can("knowledge.write") or actor.can("content.review"))


def doc_version_detail(db: Session, v: KnowledgeDocumentVersion, actor: Actor | None = None) -> dict[str, Any]:
    users = {u.id: u for u in db.execute(select(User).where(User.id.in_({v.authored_by, v.reviewed_by} - {None})))
             .scalars()}
    linked = db.execute(select(RuleVersion).join(RuleKnowledgeLink, RuleKnowledgeLink.rule_version_id == RuleVersion.id)
                        .where(RuleKnowledgeLink.document_version_id == v.id)).scalars().all()
    return {**doc_version_summary(v), **{f: getattr(v, f) for f in DOC_FIELDS},
            "document_id": v.document.public_id, "collection": v.document.collection.key,
            "change_reason": v.change_reason, "review_note": v.review_note, "text_hash": v.text_hash,
            "authored_by": user_label(users.get(v.authored_by)), "reviewed_by": user_label(users.get(v.reviewed_by)),
            "approvals": approval_history(v),
            "chunk_count": len(v.chunks), "current_hash": document_hash(v),
            "linked_rules": [{"rule_id": r.rule.public_id, "version": r.version_no, "state": r.state}
                             for r in linked]} | _withheld(v, actor)


def _withheld(v: KnowledgeDocumentVersion, actor: Actor | None) -> dict[str, Any]:
    if kb.is_restricted(v) and not can_read_restricted(actor):
        return {"content": "", "content_withheld": True}
    return {"content_withheld": False}


def _new_doc_version(db: Session, doc: KnowledgeDocument, actor: Actor, version_no: int, data: dict[str, Any],
                     change_reason: str, flags: list[str] | None = None, author_id=None) -> KnowledgeDocumentVersion:
    v = KnowledgeDocumentVersion(document_id=doc.id, version_no=version_no, authored_by=author_id or actor.id,
                                 change_reason=change_reason, text_hash=sha256_text(data["content"]),
                                 import_flags=flags if flags is not None else kb.scan_flags(data["content"]), **data)
    db.add(v)
    db.flush()
    db.refresh(v)
    kb.reindex(db, v)
    return v


# ----------------------------------------------------------------------------- collections


@router.get("/knowledge/collections")
def list_collections(_: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    return [{"id": str(c.id), "key": c.key, "name": c.name, "description": c.description,
             "access_scope": c.access_scope}
            for c in db.execute(select(KnowledgeCollection).order_by(KnowledgeCollection.key)).scalars()]


@router.post("/knowledge/collections", status_code=201)
def create_collection(body: CollectionIn, actor: Actor = Depends(require("knowledge.write")),
                      db: Session = Depends(get_db)):
    if db.execute(select(KnowledgeCollection).where(KnowledgeCollection.key == body.key)).scalar_one_or_none():
        raise conflict("COLLECTION_EXISTS", "Collection key already exists")
    c = KnowledgeCollection(**body.model_dump())
    db.add(c)
    log(db, actor, "collection.created", "knowledge_collection", body.key)
    db.commit()
    return {"id": str(c.id), **body.model_dump()}


# ----------------------------------------------------------------------------- documents


@router.get("/knowledge/documents")
def list_documents(page: Page = Depends(), q: str | None = Query(None, max_length=100),
                   collection: str | None = None, state: str | None = None,
                   _: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    stmt = select(KnowledgeDocument).join(KnowledgeCollection).order_by(KnowledgeDocument.public_id)
    if collection:
        stmt = stmt.where(KnowledgeCollection.key == collection)
    if q or state:
        sub = select(KnowledgeDocumentVersion.document_id)
        if q:
            sub = sub.where(KnowledgeDocumentVersion.title.ilike(f"%{like_escape(q)}%", escape="\\"))
        if state:
            sub = sub.where(KnowledgeDocumentVersion.state == state)
        stmt = stmt.where(or_(KnowledgeDocument.id.in_(sub),
                              KnowledgeDocument.public_id.ilike(f"%{like_escape(q)}%", escape="\\"))
                          if q and not state else KnowledgeDocument.id.in_(sub))
    rows, total = page.apply(db, stmt)
    return page.envelope([doc_out(d) for d in rows], total)


@router.post("/knowledge/documents", status_code=201)
def create_document(response: Response, body: DocCreateIn, actor: Actor = Depends(require("knowledge.write")),
                    db: Session = Depends(get_db)):
    if not DOC_ID_RE.match(body.public_id):
        raise invalid("Document ID must look like KB-SECRETS", [{"loc": "public_id", "msg": "invalid format"}])
    if db.execute(select(KnowledgeDocument).where(KnowledgeDocument.public_id == body.public_id)).scalar_one_or_none():
        raise conflict("DOCUMENT_EXISTS", f"Document {body.public_id} already exists")
    _check_license(body)
    col = _collection(db, body.collection)
    doc = KnowledgeDocument(public_id=body.public_id, collection_id=col.id, created_by=actor.id)
    db.add(doc)
    db.flush()
    v = _new_doc_version(db, doc, actor, 1, {f: getattr(body, f) for f in DOC_FIELDS},
                         body.change_reason or "Initial version")
    log(db, actor, "document.created", "document", body.public_id, {"version": 1, "flags": v.import_flags})
    db.commit()
    db.refresh(doc)
    created(response, f"/knowledge/documents/{doc.public_id}")
    return doc_out(doc)


@router.get("/knowledge/documents/{public_id}")
def get_document(public_id: str, actor: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    doc = _doc(db, public_id)
    out = doc_out(doc)
    out["latest_detail"] = doc_version_detail(db, doc.versions[-1], actor) if doc.versions else None
    return out


@router.get("/knowledge/documents/{public_id}/versions/{version_no}")
def get_document_version(public_id: str, version_no: int, actor: Actor = Depends(require("read")),
                         db: Session = Depends(get_db)):
    return doc_version_detail(db, version_or_404(_doc(db, public_id).versions, version_no, "document"), actor)


@router.post("/knowledge/documents/{public_id}/versions", status_code=201)
def new_document_version(response: Response, public_id: str, body: NewVersionIn, actor: Actor = Depends(require("knowledge.write")),
                         db: Session = Depends(get_db)):
    doc = _doc(db, public_id)
    lifecycle.ensure_no_open_draft(doc.versions)
    src = version_or_404(doc.versions, body.from_version, "document") if body.from_version else doc.versions[-1]
    v = _new_doc_version(db, doc, actor, lifecycle.next_version_no(doc.versions),
                         {f: getattr(src, f) for f in DOC_FIELDS}, body.change_reason)
    log(db, actor, "document.version_created", "document", public_id, {"version": v.version_no})
    db.commit()
    created(response, f"/knowledge/documents/{public_id}/versions/{v.version_no}")
    return doc_version_detail(db, v, actor)


@router.patch("/knowledge/documents/{public_id}/versions/{version_no}")
def patch_document_version(public_id: str, version_no: int, body: DocPatchIn,
                           actor: Actor = Depends(require("knowledge.write")), db: Session = Depends(get_db)):
    doc = _doc(db, public_id)
    v = version_or_404(doc.versions, version_no, "document")
    lifecycle.ensure_editable(v, body.revision)
    _check_license(body)
    for f in DOC_FIELDS:
        setattr(v, f, getattr(body, f))
    if body.change_reason:
        v.change_reason = body.change_reason
    v.text_hash = sha256_text(v.content)
    v.import_flags = kb.scan_flags(v.content)
    kb.reindex(db, v)
    lifecycle.mark_edited(v)
    log(db, actor, "document.version_edited", "document", public_id, {"version": version_no})
    db.commit()
    return doc_version_detail(db, v, actor)


@router.post("/knowledge/documents/{public_id}/versions/{version_no}/submit")
def submit_document_version(public_id: str, version_no: int, body: SubmitIn,
                            actor: Actor = Depends(require("knowledge.write")), db: Session = Depends(get_db)):
    v = version_or_404(_doc(db, public_id).versions, version_no, "document")
    lifecycle.submit(db, actor, v, "document", public_id, lambda: document_hash(v), body.revision)
    db.commit()
    return doc_version_detail(db, v, actor)


@router.post("/knowledge/documents/{public_id}/versions/{version_no}/review")
def review_document_version(public_id: str, version_no: int, body: ReviewIn,
                            actor: Actor = Depends(require("content.review")), db: Session = Depends(get_db),
                            settings: Settings = Depends(get_settings)):
    v = version_or_404(_doc(db, public_id).versions, version_no, "document")
    lifecycle.review(db, actor, settings, v, "document", public_id, body.decision, body.content_hash, body.note,
                     lambda: document_hash(v))
    db.commit()
    return doc_version_detail(db, v, actor)


@router.post("/knowledge/search")
def search_knowledge(body: SearchIn, actor: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    include_drafts = body.include_drafts and (actor.can("knowledge.write") or actor.can("content.review"))
    return {"results": kb.search(db, body.q, include_drafts=include_drafts, collection=body.collection,
                                 limit=body.limit, include_restricted=can_read_restricted(actor)),
            "include_drafts": include_drafts}


# ----------------------------------------------------------------------------- imports


def batch_out(b: ImportBatch) -> dict[str, Any]:
    return {"id": str(b.id), "kind": b.kind, "filename": b.filename, "file_sha256": b.file_sha256, "state": b.state,
            "items": b.items, "result": b.result, "created_at": b.created_at,
            "summary": {"total": len(b.items), "valid": sum(1 for i in b.items if not i["errors"]),
                        "invalid": sum(1 for i in b.items if i["errors"]),
                        "flagged": sum(1 for i in b.items if i["flags"])}}


@router.post("/imports", status_code=201)
async def create_import(response: Response, file: UploadFile = File(...), kind: Literal["documents", "rules"] = Form("documents"),
                        collection: str = Form("security"), actor: Actor = Depends(require("imports.write")),
                        db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    raw = await file.read(settings.max_upload_bytes + 1)
    if len(raw) > settings.max_upload_bytes:
        raise ApiError(413, "PAYLOAD_TOO_LARGE", f"Upload exceeds {settings.max_upload_bytes} bytes")
    name = (file.filename or "upload").replace("\\", "/").rsplit("/", 1)[-1][:255]
    try:
        if kind == "documents":
            parsed = kb.parse_documents(name, raw, max_entries=settings.max_zip_entries,
                                        max_total=settings.max_zip_uncompressed_bytes, default_collection=collection)
        else:
            parsed = kb.parse_rules(name, raw)
    except (ValueError, UnicodeDecodeError) as exc:
        log(db, actor, "import.rejected", "import", name, {"reason": str(exc)[:300]}, outcome="failed")
        db.commit()
        raise invalid(f"Import rejected: {exc}", code="IMPORT_REJECTED") from exc
    except Exception as exc:  # malformed zip/json/yaml
        log(db, actor, "import.rejected", "import", name, {"reason": type(exc).__name__}, outcome="failed")
        db.commit()
        raise invalid("Import rejected: file could not be parsed", code="IMPORT_REJECTED") from exc

    items = []
    seen: set[str] = set()
    for i, p in enumerate(parsed):
        key = p.data.get("public_id") or p.data.get("id") or ""
        errors = list(p.errors)
        if key in seen:
            errors.append(f"duplicate id {key} within this file")
        seen.add(key)
        action = "error"
        if not errors:
            if kind == "documents":
                existing = db.execute(select(KnowledgeDocument).where(KnowledgeDocument.public_id == key)) \
                    .scalar_one_or_none()
                if existing and not db.execute(select(KnowledgeCollection).where(
                        KnowledgeCollection.key == p.data.get("collection"))).scalar_one_or_none():
                    errors.append("unknown collection")
                elif existing is None and not db.execute(select(KnowledgeCollection).where(
                        KnowledgeCollection.key == p.data.get("collection"))).scalar_one_or_none():
                    errors.append(f"unknown collection {p.data.get('collection')}")
            else:
                existing = db.execute(select(Rule).where(Rule.public_id == key)).scalar_one_or_none()
                if not db.execute(select(RuleCategory).where(RuleCategory.key == p.data.get("category"))) \
                        .scalar_one_or_none():
                    errors.append(f"unknown category {p.data.get('category')}")
            if existing is not None and any(v.state in ("draft", "in_review", "rejected") for v in existing.versions):
                errors.append("an open draft already exists for this id")
            if existing is not None and existing.versions:
                same = (kind == "documents" and existing.versions[-1].text_hash == sha256_text(p.data["content"]))
                if same:
                    errors.append("identical content to the latest version (duplicate)")
            if not errors:
                action = "new_version" if existing else "create"
        items.append({"index": i, "origin": p.origin, "id": key, "title": p.data.get("title") or p.data.get("name", ""),
                      "action": action, "errors": errors, "flags": p.flags, "data": p.data})
    batch = ImportBatch(kind=kind, filename=name, file_sha256=sha256_bytes(raw), items=items, created_by=actor.id)
    db.add(batch)
    db.flush()
    log(db, actor, "import.previewed", "import", batch.id, {"filename": name, "items": len(items)})
    db.commit()
    created(response, f"/imports/{batch.id}")
    return batch_out(batch)


@router.get("/imports")
def list_imports(page: Page = Depends(), _: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    rows, total = page.apply(db, select(ImportBatch).order_by(ImportBatch.created_at.desc()))
    return page.envelope([{k: v for k, v in batch_out(b).items() if k != "items"} for b in rows], total)


@router.get("/imports/{batch_id}")
def get_import(batch_id: str, _: Actor = Depends(require("read")), db: Session = Depends(get_db)):
    b = db.get(ImportBatch, parse_uuid(batch_id, "import"))
    if b is None:
        raise not_found("import")
    return batch_out(b)


class ConfirmIn(In):
    skip: list[int] = Field(default_factory=list)


@router.post("/imports/{batch_id}/confirm")
def confirm_import(batch_id: str, body: ConfirmIn, actor: Actor = Depends(require("imports.write")),
                   db: Session = Depends(get_db)):
    from .rules import RuleContentIn, _validate_content

    b = db.get(ImportBatch, parse_uuid(batch_id, "import"))
    if b is None:
        raise not_found("import")
    if b.state != "previewed":
        raise conflict("IMPORT_FINALISED", f"Import is already {b.state}")
    created: list[str] = []
    try:
        for item in b.items:
            if item["errors"] or item["index"] in body.skip or item["action"] == "error":
                continue
            d = item["data"]
            if b.kind == "documents":
                doc = db.execute(select(KnowledgeDocument).where(KnowledgeDocument.public_id == item["id"])) \
                    .scalar_one_or_none()
                if doc is None:
                    doc = KnowledgeDocument(public_id=item["id"], collection_id=_collection(db, d["collection"]).id,
                                            created_by=actor.id)
                    db.add(doc)
                    db.flush()
                    db.refresh(doc)
                else:
                    lifecycle.ensure_no_open_draft(doc.versions)
                data = {f: d.get(f, "" if f not in ("tags",) else []) for f in DOC_FIELDS}
                data["confidentiality"] = d.get("confidentiality") or "internal"
                # The uploader wrote this content, so they are its author; the confirmer is recorded as a
                # contributor. Neither may approve it (see lifecycle._contributed).
                dv = _new_doc_version(db, doc, actor, lifecycle.next_version_no(doc.versions), data,
                                      f"Imported from {b.filename}", flags=item["flags"], author_id=b.created_by)
                log(db, actor, "document.imported", "document", item["id"], {"version": dv.version_no,
                                                                             "batch": str(b.id)})
            else:
                content = RuleContentIn.model_validate({
                    **{k: d[k] for k in d if k in RuleContentIn.model_fields},
                    "condition": d.get("applies_when"), "change_reason": f"Imported from {b.filename}"})
                rule = db.execute(select(Rule).where(Rule.public_id == item["id"])).scalar_one_or_none()
                cat = db.execute(select(RuleCategory).where(RuleCategory.key == d["category"])).scalar_one()
                data = _validate_content(item["id"], cat.key, content)
                if rule is None:
                    rule = Rule(public_id=item["id"], category_id=cat.id, created_by=actor.id)
                    db.add(rule)
                    db.flush()
                    db.refresh(rule)
                else:
                    lifecycle.ensure_no_open_draft(rule.versions)
                rv = RuleVersion(rule_id=rule.id, version_no=lifecycle.next_version_no(rule.versions),
                                 authored_by=b.created_by, change_reason=content.change_reason, **data)
                db.add(rv)
                db.flush()
                log(db, actor, "rule.imported", "rule", item["id"], {"version": rv.version_no, "batch": str(b.id)})
            created.append(item["id"])
    except ApiError:
        db.rollback()
        raise
    b.state = "confirmed"
    b.result = {"created_drafts": created, "skipped": len(b.items) - len(created)}
    log(db, actor, "import.confirmed", "import", b.id, b.result)
    db.commit()
    return batch_out(b)


@router.post("/imports/{batch_id}/discard")
def discard_import(batch_id: str, actor: Actor = Depends(require("imports.write")), db: Session = Depends(get_db)):
    b = db.get(ImportBatch, parse_uuid(batch_id, "import"))
    if b is None:
        raise not_found("import")
    if b.state != "previewed":
        raise conflict("IMPORT_FINALISED", f"Import is already {b.state}")
    b.state = "discarded"
    log(db, actor, "import.discarded", "import", b.id)
    db.commit()
    return batch_out(b)

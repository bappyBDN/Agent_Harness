"""Release compilation (snapshot -> deterministic files) and verification.

The same ``validate_snapshot`` and ``verify_release_dir`` functions run in the API
publish worker, in CI on the policy-registry repository, and in ``harness sync``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from .canonical import canonical_json, content_hash, pretty_json, sha256_text
from .schema import (
    ENFORCEMENT_ORDER,
    AgentArtifact,
    ExceptionArtifact,
    GuideArtifact,
    Manifest,
    ManifestFile,
    PackArtifact,
    RuleArtifact,
)
from .signing import key_fingerprint, sign, verify

MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
ALLOWED_TOP = {"rules", "packs", "agents", "guides", "exceptions", MANIFEST, SIGNATURE, "README.md"}


class ReleaseError(Exception):
    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("; ".join(errors))


@dataclass
class Snapshot:
    release_key: str
    created_at: datetime
    parent_release_key: str | None = None
    rules: list[RuleArtifact] = field(default_factory=list)
    packs: list[PackArtifact] = field(default_factory=list)
    agents: list[AgentArtifact] = field(default_factory=list)
    guides: list[GuideArtifact] = field(default_factory=list)
    exceptions: list[ExceptionArtifact] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "release_key": self.release_key,
            "parent_release_key": self.parent_release_key,
            "created_at": self.created_at.isoformat(),
            "rules": [r.model_dump(mode="json") for r in sorted(self.rules, key=lambda r: (r.id, r.version))],
            "packs": [p.model_dump(mode="json") for p in sorted(self.packs, key=lambda p: (p.key, p.version))],
            "agents": [a.model_dump(mode="json") for a in sorted(self.agents, key=lambda a: (a.key, a.version))],
            "guides": [
                g.model_dump(mode="json") for g in sorted(self.guides, key=lambda g: (g.document_id, g.version))
            ],
            "exceptions": [e.model_dump(mode="json") for e in sorted(self.exceptions, key=lambda e: e.id)],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Snapshot":
        return cls(
            release_key=data["release_key"],
            parent_release_key=data.get("parent_release_key"),
            created_at=datetime.fromisoformat(data["created_at"]),
            rules=[RuleArtifact.model_validate(r) for r in data.get("rules", [])],
            packs=[PackArtifact.model_validate(p) for p in data.get("packs", [])],
            agents=[AgentArtifact.model_validate(a) for a in data.get("agents", [])],
            guides=[GuideArtifact.model_validate(g) for g in data.get("guides", [])],
            exceptions=[ExceptionArtifact.model_validate(e) for e in data.get("exceptions", [])],
        )

    def snapshot_hash(self) -> str:
        """Hash of policy *content* only; release identity (key, parent, time) is signed in the manifest.

        A rollback therefore shows the same snapshot hash as the release it restores.
        """
        data = self.to_dict()
        for k in ("created_at", "release_key", "parent_release_key"):
            data.pop(k)
        return content_hash(data)


def validate_snapshot(snap: Snapshot) -> list[str]:
    """Cross-reference and conflict checks that must pass before a release is published."""
    errors: list[str] = []
    rules = {(r.id, r.version): r for r in snap.rules}
    rule_ids: dict[str, int] = {}
    for r in snap.rules:
        if r.id in rule_ids:
            errors.append(f"rule {r.id} appears in two versions (v{rule_ids[r.id]} and v{r.version}); "
                          "a release may contain only one version of a rule")
        rule_ids[r.id] = r.version
        expected = content_hash(r.hashable())
        if r.content_hash != expected:
            errors.append(f"rule {r.id}@{r.version} content hash mismatch (approved content was altered)")
        if r.enforcement.mandatory and r.enforcement.waivable and r.severity == "critical":
            errors.append(f"rule {r.id}@{r.version}: critical mandatory rules must be non-waivable")
    guides = {(g.document_id, g.version) for g in snap.guides}
    for g in snap.guides:
        if g.content_hash != sha256_text(g.content):
            errors.append(f"guide {g.document_id}@{g.version} content hash mismatch")
        if not g.license:
            errors.append(f"guide {g.document_id}@{g.version} has no license; unknown-license content cannot ship")
        elif g.license.upper().startswith("CC-BY") and not g.attribution.strip():
            errors.append(f"guide {g.document_id}@{g.version} is {g.license} but has no attribution text")
    for r in snap.rules:
        for ref in r.guides:
            if (ref.document_id, ref.version) not in guides:
                errors.append(f"rule {r.id}@{r.version} references guide {ref.document_id}@{ref.version} "
                              "which is not in the release")
    pack_keys: dict[str, int] = {}
    for p in snap.packs:
        if p.key in pack_keys:
            errors.append(f"pack {p.key} appears in two versions")
        pack_keys[p.key] = p.version
        for ref in p.rules:
            rule = rules.get((ref.id, ref.version))
            if rule is None:
                errors.append(f"pack {p.key}@{p.version} references {ref.id}@{ref.version} which is not in the release")
                continue
            if ref.enforcement_override and (
                ENFORCEMENT_ORDER.index(ref.enforcement_override) < ENFORCEMENT_ORDER.index(rule.enforcement.mode)
            ):
                errors.append(
                    f"pack {p.key} lowers enforcement of {ref.id} from {rule.enforcement.mode} to "
                    f"{ref.enforcement_override}; packs may only make rules stricter"
                )
    for a in snap.agents:
        for key in a.packs:
            if key not in pack_keys:
                errors.append(f"agent {a.key}@{a.version} uses pack {key} which is not in the release")
    for e in snap.exceptions:
        rule = rules.get((e.rule_id, e.rule_version))
        if rule is None:
            errors.append(f"exception {e.id} targets {e.rule_id}@{e.rule_version} which is not in the release")
        elif not rule.enforcement.waivable:
            errors.append(f"exception {e.id} targets non-waivable rule {e.rule_id}")
    return errors


def _rule_path(r: RuleArtifact) -> str:
    return f"rules/{r.category.replace('.', '/')}/{r.id}/v{r.version}.json"


def compile_files(snap: Snapshot) -> dict[str, tuple[str, str]]:
    """Return {path: (kind, text)} for every artifact file (excluding manifest/signature)."""
    files: dict[str, tuple[str, str]] = {}
    for r in snap.rules:
        files[_rule_path(r)] = ("rule", pretty_json(r.model_dump(mode="json")))
    for p in snap.packs:
        files[f"packs/{p.key}/v{p.version}.json"] = ("pack", pretty_json(p.model_dump(mode="json")))
    for a in snap.agents:
        files[f"agents/{a.key}/v{a.version}.json"] = ("agent", pretty_json(a.model_dump(mode="json")))
    for g in snap.guides:
        files[f"guides/{g.document_id}/v{g.version}.json"] = ("guide", pretty_json(g.model_dump(mode="json")))
    for e in snap.exceptions:
        files[f"exceptions/{e.id}.json"] = ("exception", pretty_json(e.model_dump(mode="json")))
    return dict(sorted(files.items()))


def build_release(snap: Snapshot, private_key, public_key_b64: str) -> dict[str, str]:
    """Validate, compile, hash and sign. Returns {path: text} including manifest + signature."""
    errors = validate_snapshot(snap)
    if errors:
        raise ReleaseError(errors)
    compiled = compile_files(snap)
    manifest = Manifest(
        release_key=snap.release_key,
        parent_release_key=snap.parent_release_key,
        created_at=snap.created_at,
        snapshot_hash=snap.snapshot_hash(),
        signing_key_fingerprint=key_fingerprint(public_key_b64),
        files=[ManifestFile(path=p, sha256=sha256_text(text), kind=kind) for p, (kind, text) in compiled.items()],
    )
    manifest_text = pretty_json(manifest.model_dump(mode="json"))
    out = {p: text for p, (_, text) in compiled.items()}
    out[MANIFEST] = manifest_text
    out[SIGNATURE] = sign(private_key, manifest_text.encode("utf-8")) + "\n"
    return out


@dataclass
class VerifiedRelease:
    manifest: Manifest
    snapshot: Snapshot
    root: Path


def _read_text(path: Path) -> str:
    # Hash exactly what is on disk; normalise CRLF that git autocrlf may introduce.
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


def verify_release_dir(root: Path, trusted_public_keys: list[str]) -> VerifiedRelease:
    """Verify signature, hashes, file allowlist and schema of a release directory.

    Raises ReleaseError listing every problem. Never returns a partially verified release.
    """
    errors: list[str] = []
    manifest_path, sig_path = root / MANIFEST, root / SIGNATURE
    if not manifest_path.is_file() or not sig_path.is_file():
        raise ReleaseError(["release is missing manifest.json or manifest.sig"])
    manifest_text = _read_text(manifest_path)
    signature = _read_text(sig_path).strip()
    if not trusted_public_keys:
        raise ReleaseError(["no trusted release public key configured"])
    if not any(verify(k, manifest_text.encode("utf-8"), signature) for k in trusted_public_keys):
        raise ReleaseError(["manifest signature does not verify against any trusted key"])
    try:
        manifest = Manifest.model_validate(json.loads(manifest_text))
    except (ValidationError, json.JSONDecodeError) as exc:
        raise ReleaseError([f"manifest is invalid: {exc}"]) from exc

    listed = {f.path: f for f in manifest.files}
    for path in sorted(p for p in root.rglob("*") if p.is_file() and ".git" not in p.relative_to(root).parts):
        rel = path.relative_to(root).as_posix()
        if rel in (MANIFEST, SIGNATURE, "README.md", ".gitattributes"):
            continue
        if path.is_symlink():
            errors.append(f"symlink not allowed: {rel}")
        elif rel not in listed:
            errors.append(f"file not listed in manifest: {rel}")
    if any(p.is_symlink() for p in root.rglob("*")):
        errors.append("release contains symlinks")

    data: dict[str, list[Any]] = {"rule": [], "pack": [], "agent": [], "guide": [], "exception": []}
    for f in manifest.files:
        if f.path.split("/")[0] not in ALLOWED_TOP or not f.path.endswith(".json"):
            errors.append(f"disallowed artifact path {f.path}")
            continue
        path = root / f.path
        if not path.is_file():
            errors.append(f"missing artifact {f.path}")
            continue
        text = _read_text(path)
        if sha256_text(text) != f.sha256:
            errors.append(f"hash mismatch for {f.path}")
            continue
        if f.kind in data:
            data[f.kind].append(json.loads(text))
    if errors:
        raise ReleaseError(errors)
    try:
        snap = Snapshot(
            release_key=manifest.release_key,
            parent_release_key=manifest.parent_release_key,
            created_at=manifest.created_at,
            rules=[RuleArtifact.model_validate(x) for x in data["rule"]],
            packs=[PackArtifact.model_validate(x) for x in data["pack"]],
            agents=[AgentArtifact.model_validate(x) for x in data["agent"]],
            guides=[GuideArtifact.model_validate(x) for x in data["guide"]],
            exceptions=[ExceptionArtifact.model_validate(x) for x in data["exception"]],
        )
    except ValidationError as exc:
        raise ReleaseError([f"artifact schema error: {exc}"]) from exc
    errors = validate_snapshot(snap)
    if snap.snapshot_hash() != manifest.snapshot_hash:
        errors.append("snapshot hash does not match manifest")
    if errors:
        raise ReleaseError(errors)
    return VerifiedRelease(manifest=manifest, snapshot=snap, root=root)


def write_release(files: dict[str, str], root: Path) -> None:
    """Write compiled files with LF endings, removing stale artifacts from previous releases."""
    root.mkdir(parents=True, exist_ok=True)
    for top in ("rules", "packs", "agents", "guides", "exceptions"):
        d = root / top
        if d.exists():
            for p in sorted(d.rglob("*"), reverse=True):
                p.unlink() if p.is_file() else p.rmdir()
            d.rmdir()
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)


__all__ = [
    "Snapshot", "ReleaseError", "validate_snapshot", "compile_files", "build_release",
    "verify_release_dir", "write_release", "VerifiedRelease", "canonical_json",
]

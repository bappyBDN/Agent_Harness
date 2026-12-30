"""Release candidates, publish worker and Git policy-registry synchronisation."""

from __future__ import annotations

import logging
import os
import subprocess
import threading
from typing import ClassVar
from datetime import timedelta
from pathlib import Path

from sqlalchemy import or_, select
from sqlalchemy.orm import Session, sessionmaker

from uesh_core.canonical import sha256_text
from uesh_core.release import ReleaseError, Snapshot, build_release, validate_snapshot, verify_release_dir, write_release
from uesh_core.schema import ExceptionArtifact
from uesh_core.signing import public_key_b64

from .. import audit
from ..config import Settings
from ..db import utcnow
from ..errors import invalid
from ..models import (
    Agent,
    PolicyException,
    PublishJob,
    Release,
    ReleaseItem,
    RulePack,
    User,
)
from .artifacts import (
    agent_artifact,
    agent_hash,
    document_hash,
    exception_artifact,
    guide_artifact,
    pack_artifact,
    pack_hash,
    rule_artifact,
    rule_hash,
)
from . import signing_keys
from .knowledge import is_restricted as kb_is_restricted
from .lifecycle import latest_approved

log = logging.getLogger("uesh.publish")
GIT_TIMEOUT = 60


def current_exceptions(db: Session, rule_version_ids: set) -> list[PolicyException]:
    now = utcnow()
    rows = db.execute(select(PolicyException).where(PolicyException.state == "approved")).scalars()
    return [e for e in rows if e.expires_at > now and e.rule_version_id in rule_version_ids]


def _approver_label(db: Session, user_id) -> str:
    u = db.get(User, user_id) if user_id else None
    return u.display_name if u else "unknown"


def next_release_key(db: Session) -> str:
    prefix = f"r{utcnow():%Y.%m.%d}"
    existing = db.execute(select(Release.release_key).where(Release.release_key.like(f"{prefix}-%"))).scalars().all()
    nums = [int(k.rsplit("-", 1)[1]) for k in existing if k.rsplit("-", 1)[1].isdigit()]
    return f"{prefix}-{max(nums, default=0) + 1}"


def latest_published(db: Session) -> Release | None:
    return db.execute(select(Release).where(Release.state == "published")
                      .order_by(Release.published_at.desc()).limit(1)).scalar_one_or_none()


def _check_approved_hash(errors: list[str], label: str, version, current: str) -> None:
    """What ships must be exactly what was approved: catches content changed in the database after review."""
    approvals = [a for a in getattr(version, "approvals", []) if a.decision == "approved"]
    if version.content_hash != current or (approvals and approvals[-1].content_hash != current):
        errors.append(f"{label} no longer matches the content that was approved; review it again")


def build_candidate(db: Session, actor_id, notes: str = "") -> Release:
    errors: list[str] = []
    items: list[ReleaseItem] = []
    rule_versions, guides, packs, agents = {}, {}, [], []
    for pack in db.execute(select(RulePack).where(RulePack.lifecycle == "active")).scalars():
        pv = latest_approved(pack.versions)
        if pv is None:
            continue
        _check_approved_hash(errors, f"pack {pack.key}@{pv.version_no}", pv, pack_hash(pv))
        packs.append(pack_artifact(pv))
        items.append(ReleaseItem(artifact_kind="pack", pack_version_id=pv.id))
        for item in pv.items:
            rv = item.rule_version
            if rv.state != "approved":
                errors.append(f"pack {pack.key} includes {rv.rule.public_id}@{rv.version_no} which is {rv.state}")
            elif rv.rule.lifecycle == "archived":
                errors.append(f"pack {pack.key} includes {rv.rule.public_id}, which is archived; approve a pack "
                              "version without it")
            rule_versions[rv.id] = rv
    if not packs:
        raise invalid("No approved rule pack exists; approve at least one pack before creating a release")
    for rv in rule_versions.values():
        _check_approved_hash(errors, f"{rv.rule.public_id}@{rv.version_no}", rv, rule_hash(rv))
        items.append(ReleaseItem(artifact_kind="rule", rule_version_id=rv.id))
        for link in rv.knowledge_links:
            dv = link.document_version
            if dv.state != "approved":
                errors.append(f"{rv.rule.public_id}@{rv.version_no} links {dv.document.public_id}@{dv.version_no} "
                              f"which is {dv.state}")
            elif kb_is_restricted(dv):
                # releases are copied to every project and to the registry remote: restricted text never ships
                errors.append(f"{rv.rule.public_id}@{rv.version_no} links {dv.document.public_id}@{dv.version_no} "
                              "which is restricted; restricted guides cannot be part of a release")
            elif dv.id not in guides:
                _check_approved_hash(errors, f"{dv.document.public_id}@{dv.version_no}", dv, document_hash(dv))
                guides[dv.id] = dv
                items.append(ReleaseItem(artifact_kind="guide", document_version_id=dv.id))
    for agent in db.execute(select(Agent)).scalars():
        av = latest_approved(agent.versions)
        if av is not None:
            _check_approved_hash(errors, f"agent {agent.key}@{av.version_no}", av, agent_hash(av))
            agents.append(agent_artifact(av))
            items.append(ReleaseItem(artifact_kind="agent", agent_version_id=av.id))
    exceptions = current_exceptions(db, set(rule_versions))
    for e in exceptions:
        items.append(ReleaseItem(artifact_kind="exception", exception_id=e.id))
    if errors:
        raise invalid("Release candidate has unapproved references", errors, code="RELEASE_INVALID")

    parent = latest_published(db)
    snap = Snapshot(
        release_key=next_release_key(db), created_at=utcnow(),
        parent_release_key=parent.release_key if parent else None,
        rules=[rule_artifact(rv) for rv in rule_versions.values()], packs=packs, agents=agents,
        guides=[guide_artifact(dv) for dv in guides.values()],
        exceptions=[ExceptionArtifact.model_validate(exception_artifact(e, _approver_label(db, e.reviewed_by)))
                    for e in exceptions],
    )
    problems = validate_snapshot(snap)
    if problems:
        raise invalid("Release candidate failed policy validation", problems, code="RELEASE_INVALID")
    release = Release(release_key=snap.release_key, notes=notes, snapshot=snap.to_dict(),
                      snapshot_hash=snap.snapshot_hash(), created_by=actor_id,
                      parent_release_id=parent.id if parent else None, items=items)
    db.add(release)
    db.flush()
    return release


def build_rollback_candidate(db: Session, actor_id, source: Release, notes: str) -> Release:
    if source.state not in ("published", "superseded"):
        raise invalid("Only published or superseded releases can be rolled back to")
    snap = Snapshot.from_dict(source.snapshot)
    rule_ids = {(r.id, r.version) for r in snap.rules}
    # Exceptions are re-evaluated *now*: a rollback must not resurrect revoked/expired waivers.
    current = [e for e in db.execute(select(PolicyException).where(PolicyException.state == "approved")).scalars()
               if e.expires_at > utcnow() and (e.rule_version.rule.public_id, e.rule_version.version_no) in rule_ids]
    snap.exceptions = [ExceptionArtifact.model_validate(exception_artifact(e, _approver_label(db, e.reviewed_by)))
                       for e in current]
    parent = latest_published(db)
    snap.release_key, snap.created_at = next_release_key(db), utcnow()
    snap.parent_release_key = parent.release_key if parent else None
    problems = validate_snapshot(snap)
    if problems:
        raise invalid("Rollback candidate failed validation", problems, code="RELEASE_INVALID")
    items = [ReleaseItem(artifact_kind=i.artifact_kind, rule_version_id=i.rule_version_id,
                         document_version_id=i.document_version_id, pack_version_id=i.pack_version_id,
                         agent_version_id=i.agent_version_id) for i in source.items if i.artifact_kind != "exception"]
    items += [ReleaseItem(artifact_kind="exception", exception_id=e.id) for e in current]
    release = Release(release_key=snap.release_key, notes=notes or f"Rollback to {source.release_key}",
                      snapshot=snap.to_dict(), snapshot_hash=snap.snapshot_hash(), created_by=actor_id,
                      parent_release_id=parent.id if parent else None, rollback_of_id=source.id, items=items)
    db.add(release)
    db.flush()
    return release


# --------------------------------------------------------------------------- git


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(
        ["git", "-c", "user.name=UESH Publisher", "-c", "user.email=uesh-publisher@localhost",
         "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", *args],
        cwd=repo, capture_output=True, text=True, timeout=GIT_TIMEOUT, check=check, env=env, shell=False,
    )


def ensure_registry(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    if not (repo / ".git").exists():
        _git(repo, "init", "-q", "-b", "main")
    (repo / ".gitattributes").write_text("* text eol=lf\n", encoding="utf-8", newline="\n")


def _tag_commit(repo: Path, tag: str) -> str | None:
    res = _git(repo, "rev-list", "-n", "1", tag, check=False)
    return res.stdout.strip() or None if res.returncode == 0 else None


README = """# UESH policy registry

Generated by the UESH publish worker. **Do not edit by hand**: every file is listed with its
SHA-256 in `manifest.json`, and `manifest.sig` is an Ed25519 signature over the manifest.
Local harnesses verify both against a pinned public key before activating a release.

Release: `{key}`
"""


# --------------------------------------------------------------------------- worker


def _claim(db: Session) -> PublishJob | None:
    now = utcnow()
    job = db.execute(
        select(PublishJob).where(or_(
            (PublishJob.state == "queued") & (PublishJob.next_attempt_at <= now),
            (PublishJob.state == "running") & (PublishJob.lease_until < now),
        )).order_by(PublishJob.created_at).limit(1).with_for_update(skip_locked=True)
    ).scalar_one_or_none()
    if job is None:
        return None
    job.state, job.lease_until, job.attempts = "running", now + timedelta(minutes=5), job.attempts + 1
    db.commit()
    return job


class PublishBlocked(RuntimeError):
    """The approved candidate is no longer safe to publish; retrying will not help."""


def publish_blockers(db: Session, release: Release) -> list[str]:
    """Reasons an approved candidate must not be published now (checked at request time and again by the worker).

    - It was built on top of a release that is no longer the newest: publishing it would silently roll back
      everything published since. Build a new candidate, or use a rollback candidate on purpose.
    - It carries a waiver that has since been revoked or has expired.
    """
    problems = []
    parent = (release.snapshot or {}).get("parent_release_key")
    latest = latest_published(db)
    if latest is not None and latest.id != release.id and parent != latest.release_key:
        problems.append(f"built on {parent or 'no release'}, but {latest.release_key} has been published since; "
                        "create a new candidate")
    now = utcnow()
    for exc in (release.snapshot or {}).get("exceptions", []):
        row = db.execute(select(PolicyException).where(PolicyException.public_id == exc.get("id"))).scalar_one_or_none()
        if row is None or row.state != "approved" or row.expires_at <= now:
            problems.append(f"waiver {exc.get('id')} is no longer approved or has expired; create a new candidate")
    return problems


def run_publish(db: Session, settings: Settings, job: PublishJob) -> None:
    release = db.get(Release, job.release_id)
    assert release is not None
    repo = settings.registry_path.resolve()
    tag = f"release/{release.release_key}"
    steps: list[str] = list(job.log or [])
    try:
        key = signing_keys.load(settings)
        if key is None:
            raise RuntimeError("release signing key not found; set UESH_SIGNING_KEY or run "
                               "`uesh-admin generate-signing-key`")
        pub = public_key_b64(key)
        snap = Snapshot.from_dict(release.snapshot)
        if snap.snapshot_hash() != release.snapshot_hash:
            raise RuntimeError("stored snapshot does not match its approved hash")
        ensure_registry(repo)
        existing = _tag_commit(repo, tag)
        if not existing and (blockers := publish_blockers(db, release)):
            raise PublishBlocked("; ".join(blockers))

        if existing:  # crash recovery: git already has this release; verify and reconcile
            _git(repo, "checkout", "-q", "main")
            verified = verify_release_dir(repo, [pub])
            if verified.manifest.release_key != release.release_key:
                raise RuntimeError(f"tag {tag} exists but working tree holds {verified.manifest.release_key}")
            commit = existing
            steps.append(f"reconciled existing tag {tag} at {commit[:12]}")
            if settings.registry_remote:  # an earlier attempt may have failed at the push; pushing again is harmless
                _git(repo, "push", settings.registry_remote, "main", tag)
                steps.append("pushed to configured remote")
        else:
            files = build_release(snap, key, pub)
            files["README.md"] = README.format(key=release.release_key)
            write_release(files, repo)
            verified = verify_release_dir(repo, [pub])  # independent check of what is on disk
            steps.append(f"compiled and verified {len(verified.manifest.files)} artifacts")
            _git(repo, "add", "-A")
            anchor = audit.head(db)  # the audit trail so far, recorded outside the database
            _git(repo, "commit", "-q", "--allow-empty", "-m", f"Publish policy release {release.release_key}\n\n"
                 f"snapshot {release.snapshot_hash}" + (f"\naudit-anchor {anchor[0]} {anchor[1]}" if anchor else ""))
            _git(repo, "tag", "-a", tag, "-m", f"UESH release {release.release_key}")
            commit = _tag_commit(repo, tag)
            steps.append(f"committed {commit[:12] if commit else '?'} and tagged {tag}")
            if settings.registry_remote:
                _git(repo, "push", settings.registry_remote, "main", tag)
                steps.append("pushed to configured remote")

        manifest_text = (repo / "manifest.json").read_bytes().decode().replace("\r\n", "\n")
        for prev in db.execute(select(Release).where(Release.state == "published")).scalars():
            prev.state = "superseded"
        release.state, release.git_commit, release.git_tag = "published", commit, tag
        release.manifest_sha256, release.published_at, release.last_error = sha256_text(manifest_text), utcnow(), ""
        job.state, job.lease_until, job.last_error, job.log = "succeeded", None, "", steps
        audit.record(db, action="release.published", entity_type="release", entity_id=release.release_key,
                     details={"commit": commit, "manifest_sha256": release.manifest_sha256, "job": str(job.id)})
        db.commit()
    except (ReleaseError, RuntimeError, subprocess.SubprocessError, OSError, ValueError) as exc:
        db.rollback()
        job = db.get(PublishJob, job.id)
        release = db.get(Release, job.release_id)
        message = str(exc)
        if isinstance(exc, subprocess.CalledProcessError):
            message = f"git {_subcommand(exc.cmd)} failed: {_scrub(exc.stderr or '', settings)[:300]}"
        steps.append(f"attempt {job.attempts} failed: {message}")
        job.last_error, job.log, job.lease_until = message[:2000], steps, None
        if isinstance(exc, PublishBlocked) or job.attempts >= job.max_attempts:
            job.state, release.state, release.last_error = "failed", "failed", message[:2000]
        else:
            job.state = "queued"
            job.next_attempt_at = utcnow() + timedelta(seconds=10 * 2 ** job.attempts)
        audit.record(db, action="release.publish_failed", entity_type="release", entity_id=release.release_key,
                     outcome="failed", details={"error": message[:500], "attempt": job.attempts})
        db.commit()
        log.warning("publish failed for %s: %s", release.release_key, message)


def restore_registry(db: Session, settings: Settings) -> list[str]:
    """Make the local git registry hold every published release again (hosts without a persistent disk).

    The database keeps each release's approved snapshot, and Ed25519 signatures are deterministic, so a release
    rebuilt with the same key is byte-for-byte what was published before. If a remote is configured and there is no
    local registry yet, it is cloned first; only releases missing from it are rebuilt (and pushed). Returns what
    was done, for the start-up log.
    """
    repo = settings.registry_path.resolve()
    notes: list[str] = []
    key = signing_keys.load(settings)
    if key is None:
        return ["no signing key; registry not restored"]
    pub = public_key_b64(key)
    if not (repo / ".git").exists() and settings.registry_remote:
        repo.parent.mkdir(parents=True, exist_ok=True)
        res = _git(repo.parent, "clone", "-q", "--", settings.registry_remote, str(repo), check=False)
        notes.append("cloned the registry remote" if res.returncode == 0 else
                     f"could not clone the registry remote: {_scrub(res.stderr, settings)[:200]}")
    ensure_registry(repo)
    if _git(repo, "rev-parse", "--verify", "-q", "main", check=False).returncode == 0:
        _git(repo, "checkout", "-q", "main")
    published = db.execute(select(Release).where(Release.state.in_(("published", "superseded")))
                           .order_by(Release.published_at)).scalars().all()
    rebuilt = []
    for release in published:
        tag = f"release/{release.release_key}"
        if _tag_commit(repo, tag):
            continue
        snap = Snapshot.from_dict(release.snapshot)
        if snap.snapshot_hash() != release.snapshot_hash:
            notes.append(f"{release.release_key}: stored snapshot does not match its approved hash; skipped")
            continue
        files = build_release(snap, key, pub)
        files["README.md"] = README.format(key=release.release_key)
        write_release(files, repo)
        verify_release_dir(repo, [pub])
        manifest_text = (repo / "manifest.json").read_bytes().decode().replace("\r\n", "\n")
        if release.manifest_sha256 and sha256_text(manifest_text) != release.manifest_sha256:
            notes.append(f"{release.release_key}: signed with a different key than when it was published; "
                         "projects must pin the current key")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "--allow-empty", "-m", f"Publish policy release {release.release_key}\n\n"
             f"snapshot {release.snapshot_hash}\nrestored from the control plane database")
        _git(repo, "tag", "-a", tag, "-m", f"UESH release {release.release_key}")
        rebuilt.append(release.release_key)
    if rebuilt:
        notes.append(f"rebuilt {len(rebuilt)} release(s) from the database: {', '.join(rebuilt)}")
        if settings.registry_remote:
            res = _git(repo, "push", settings.registry_remote, "main", *[f"release/{k}" for k in rebuilt], check=False)
            notes.append("pushed them to the registry remote" if res.returncode == 0 else
                         f"push to the registry remote failed: {_scrub(res.stderr, settings)[:200]}")
        audit.record(db, action="registry.restored", entity_type="registry", entity_id="local",
                     details={"rebuilt": rebuilt})
        db.commit()
    elif published:
        notes.append(f"registry holds all {len(published)} published release(s)")
    return notes


def registry_messages(repo: Path) -> str:
    """All commit messages on the registry's main branch ('' if there is no registry yet)."""
    if not (repo / ".git").exists():
        return ""
    res = _git(repo, "log", "--format=%B", "main", check=False)
    return res.stdout if res.returncode == 0 else ""


def _subcommand(cmd) -> str:
    args = list(cmd or [])[1:]
    while len(args) >= 2 and args[0] == "-c":
        args = args[2:]
    return args[0] if args else ""


def _scrub(text: str, settings: Settings) -> str:
    """git error output is shown to every reader: never let a remote URL or credentials in it through."""
    import re

    if settings.registry_remote:
        text = text.replace(settings.registry_remote, "<remote>")
    return re.sub(r"://[^@/\s]+@", "://<redacted>@", text)


def process_pending(factory: sessionmaker, settings: Settings, max_jobs: int = 10) -> int:
    done = 0
    while done < max_jobs:
        with factory() as db:
            job = _claim(db)
            if job is None:
                break
            run_publish(db, settings, job)
            done += 1
    return done


# Follow-up checks after a wake-up: the request that queued the job may commit a moment after it calls wake().
WAKE_RECHECKS = (1.0, 5.0, 15.0)


def wake_worker() -> None:
    """Tell the in-process worker that a publish job was queued (no-op when the worker runs elsewhere)."""
    if Worker.active is not None:
        Worker.active.wake_event.set()


class Worker(threading.Thread):
    """In-process publish worker.

    It checks the queue once at start, right after every wake_worker() call, and otherwise only every
    ``idle_interval`` seconds (a safety net for jobs queued by another process, e.g. `uesh-admin approve-curated`).
    It does not poll every few seconds: a serverless database such as Neon suspends only after minutes without
    queries, and a tight loop would keep it running (and billed) around the clock.
    """

    active: ClassVar["Worker | None"] = None  # the running in-process worker, for wake_worker()

    def __init__(self, factory: sessionmaker, settings: Settings, idle_interval: float | None = None):
        super().__init__(daemon=True, name="uesh-publish-worker")
        self.factory, self.settings = factory, settings
        self.idle_interval = settings.worker_idle_interval_seconds if idle_interval is None else idle_interval
        self.stop_event = threading.Event()
        self.wake_event = threading.Event()

    def start(self) -> None:
        Worker.active = self
        super().start()

    def stop(self) -> None:
        self.stop_event.set()
        self.wake_event.set()

    def _process(self) -> None:
        try:
            process_pending(self.factory, self.settings)
        except Exception:
            log.exception("publish worker iteration failed")

    def run(self) -> None:
        self._process()  # jobs queued before this start (bootstrap approve-curated, an interrupted publish)
        while not self.stop_event.is_set():
            woken = self.wake_event.wait(self.idle_interval)
            if self.stop_event.is_set():
                break
            self.wake_event.clear()
            if not woken:
                self._process()
                continue
            for delay in WAKE_RECHECKS:
                if self.stop_event.wait(delay):
                    break
                self._process()
        if Worker.active is self:
            Worker.active = None

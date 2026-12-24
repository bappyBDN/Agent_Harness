"""Fetch, verify and atomically activate a pinned policy release."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from uesh_core.canonical import sha256_text
from uesh_core.release import ReleaseError, VerifiedRelease, verify_release_dir
from uesh_core.signing import key_fingerprint

from .config import HarnessConfig, Lock, state_dir

GIT_TIMEOUT = 120


class SyncError(Exception):
    pass


def _git(cwd: Path | None, *args: str) -> str:
    # Only https and local transports; ext::/ssh command transports are refused.
    cmd = ["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
           "-c", "protocol.file.allow=always", "-c", "core.autocrlf=false", "-c", "core.symlinks=false",
           "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false", *args]
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=GIT_TIMEOUT, env=env, shell=False)
    if res.returncode != 0:
        raise SyncError(f"git {args[0]} failed: {res.stderr.strip()[:300]}")
    return res.stdout


def _source_url(source: str, root: Path) -> str:
    if source.startswith("https://"):
        return source
    if re.match(r"^[a-z][a-z0-9+.\-]*://", source) or source.startswith(("ext::", "-")) or "::" in source:
        raise SyncError("policy.source must be an https:// URL or a local path")
    path = (root / source).resolve() if not Path(source).is_absolute() else Path(source).resolve()
    if not (path / ".git").exists() and not path.name.endswith(".git"):
        raise SyncError(f"policy source {path} is not a git repository")
    return str(path)


def cache_dir(root: Path) -> Path:
    d = state_dir(root) / "cache"
    d.mkdir(exist_ok=True)
    return d


# The only settings a mirror made by `git clone --bare` has. Anything else (a filter driver, fsmonitor, sshCommand,
# a pager...) can make git run a program, so such a mirror is thrown away and cloned again.
_MIRROR_KEYS = re.compile(r"^(core\.(repositoryformatversion|filemode|bare|ignorecase|precomposeunicode|symlinks|"
                          r"logallrefupdates)|remote\.origin\.(url|fetch|mirror|tagopt))$")


def _mirror_is_clean(mirror: Path) -> bool:
    config = mirror / "config"
    if not config.is_file() or (mirror / "hooks").is_symlink():
        return False
    res = subprocess.run(["git", "config", "--file", str(config), "--name-only", "--list"], capture_output=True,
                         text=True, timeout=GIT_TIMEOUT, shell=False, env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"})
    keys = [k.strip().lower() for k in res.stdout.splitlines() if k.strip()]
    return res.returncode == 0 and all(_MIRROR_KEYS.match(k) for k in keys)


def _remove_tree(path: Path) -> None:
    """Delete a folder git wrote (its object files are read-only on Windows)."""
    import stat

    def _retry(func, target, _exc):
        os.chmod(target, stat.S_IWRITE)
        func(target)

    shutil.rmtree(path, onexc=_retry)


def _mirror(root: Path, url: str) -> Path:
    mirror = cache_dir(root) / "registry.git"
    if mirror.exists() and not _mirror_is_clean(mirror):
        _remove_tree(mirror)
    if not mirror.exists():
        _git(None, "clone", "--bare", "--quiet", "--", url, str(mirror))
    else:
        _git(mirror, "fetch", "--quiet", "--prune", "--tags", "--force", "--", url, "+refs/heads/*:refs/heads/*")
    return mirror


def list_remote_releases(mirror: Path) -> list[str]:
    out = _git(mirror, "tag", "--list", "release/*", "--sort=-creatordate")
    return [t.removeprefix("release/") for t in out.split()]


def _export(mirror: Path, tag: str, dest: Path) -> str:
    commit = _git(mirror, "rev-list", "-n", "1", f"refs/tags/{tag}").strip()
    if not re.fullmatch(r"[0-9a-f]{40,64}", commit):
        raise SyncError(f"tag {tag} not found in registry")
    dest.mkdir(parents=True)
    _git(mirror, f"--work-tree={dest}", "checkout", "--force", commit, "--", ".")
    return commit


def _cached_created_at(path: Path, cfg: HarnessConfig):
    try:
        return verify_release_dir(path, cfg.policy.trusted_keys).manifest.created_at
    except (ReleaseError, OSError):
        return None


@dataclass
class SyncResult:
    release: VerifiedRelease
    lock: Lock
    previous: str | None
    offline: bool = False


def sync(root: Path, cfg: HarnessConfig, *, release_key: str | None = None, latest: bool = False,
         previous_lock: Lock | None = None) -> SyncResult:
    url = _source_url(cfg.policy.source, root)
    mirror = _mirror(root, url)
    if latest:
        tags = list_remote_releases(mirror)
        if not tags:
            raise SyncError("registry has no published releases")
        release_key = tags[0]  # tag dates are not signed; the signed date is checked below against the current one
    release_key = release_key or cfg.policy.release
    if not release_key:
        raise SyncError("no release pinned; use `harness sync --latest` or `--release <key>`")
    if not re.fullmatch(r"[a-z0-9][a-z0-9.\-]{1,63}", release_key):
        raise SyncError("invalid release key")

    releases = cache_dir(root) / "releases"
    releases.mkdir(exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="stage-", dir=releases))
    try:
        commit = _export(mirror, f"release/{release_key}", staging / "r")
        try:
            verified = verify_release_dir(staging / "r", cfg.policy.trusted_keys)
        except ReleaseError as exc:
            raise SyncError("release verification failed; keeping the previous verified release:\n  - "
                            + "\n  - ".join(exc.errors)) from exc
        if verified.manifest.release_key != release_key:
            raise SyncError(f"tag release/{release_key} contains manifest for {verified.manifest.release_key}")
        final = releases / release_key
        if final.exists():
            shutil.rmtree(final)
        os.replace(staging / "r", final)
    finally:
        shutil.rmtree(staging, ignore_errors=True)

    verified = verify_release_dir(final, cfg.policy.trusted_keys)
    if latest and previous_lock and previous_lock.release_key != release_key:
        before = _cached_created_at(releases / previous_lock.release_key, cfg)
        if before and verified.manifest.created_at < before:
            raise SyncError(f"the newest release tag points to {release_key}, which is older than the release this "
                            f"project already uses ({previous_lock.release_key}); refusing to roll back. Pin it on "
                            f"purpose with `harness sync --release {release_key}` if that is intended.")
    manifest_text = (final / "manifest.json").read_bytes().decode().replace("\r\n", "\n")
    fingerprint = next(key_fingerprint(k) for k in cfg.policy.trusted_keys
                       if key_fingerprint(k) == verified.manifest.signing_key_fingerprint)
    lock = Lock(release_key=release_key, manifest_sha256=sha256_text(manifest_text),
                snapshot_hash=verified.manifest.snapshot_hash, key_fingerprint=fingerprint, git_commit=commit,
                synced_at=datetime.now(timezone.utc),
                adapters=previous_lock.adapters if previous_lock else {})
    return SyncResult(verified, lock, previous_lock.release_key if previous_lock else None)


def load_active(root: Path, cfg: HarnessConfig, lock: Lock | None) -> VerifiedRelease:
    """Re-verify the pinned cached release on every use (detects local tampering)."""
    if lock is None:
        raise SyncError("no harness.lock; run `harness sync`")
    path = cache_dir(root) / "releases" / lock.release_key
    if not path.exists():
        raise SyncError(f"release {lock.release_key} is pinned but not cached; run `harness sync`")
    try:
        verified = verify_release_dir(path, cfg.policy.trusted_keys)
    except ReleaseError as exc:
        raise SyncError("cached release failed verification (possible tampering); run `harness sync`:\n  - "
                        + "\n  - ".join(exc.errors)) from exc
    manifest_text = (path / "manifest.json").read_bytes().decode().replace("\r\n", "\n")
    if sha256_text(manifest_text) != lock.manifest_sha256:
        raise SyncError("cached manifest does not match harness.lock")
    if lock.key_fingerprint and verified.manifest.signing_key_fingerprint != lock.key_fingerprint:
        raise SyncError("cached release is signed by a different key than harness.lock records; run `harness sync`")
    return verified

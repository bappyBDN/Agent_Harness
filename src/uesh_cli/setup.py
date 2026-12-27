"""Helpers for `harness setup`: one command that connects a project to approved policy and installs agent files.

Nothing here weakens verification. The registry and trusted key are remembered per user so the next project needs
no flags, but a remembered key is only used to create a new harness.yaml; it never changes the trust of an existing
one. Every release is still verified against the keys in the project's own harness.yaml.
"""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

import yaml

from .config import atomic_write

CONNECTION_FILE = "connection.yaml"

# Files or folders in a project that show which coding agents its developers use.
ADAPTER_FILES: dict[str, tuple[str, ...]] = {
    "claude-code": ("CLAUDE.md", ".claude"),
    "codex": ("AGENTS.md", ".codex"),
    "cursor": (".cursor", ".cursorrules"),
    "copilot": (".github/copilot-instructions.md",),
}
# Agent command-line tools on PATH.
ADAPTER_COMMANDS: dict[str, str] = {"claude-code": "claude", "codex": "codex"}
DEFAULT_ADAPTERS = ["claude-code", "codex"]  # the two integration-tested formats

TOOL_HINTS = {
    "semgrep": "pip install semgrep==1.190.0",
    "bandit": "pip install bandit==1.9.4",
    "gitleaks": "download gitleaks 8.30.0 from github.com/gitleaks/gitleaks/releases, check its SHA-256, put it on PATH",
    "pip-audit": "pip install pip-audit==2.10.1",
    "npm": "install Node.js 18+ (npm 7+ reads lockfile v2/v3)",
}


def user_config_dir() -> Path:
    if os.environ.get("UESH_CONFIG_HOME"):
        return Path(os.environ["UESH_CONFIG_HOME"])
    if os.name == "nt":
        return Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming") / "uesh"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "uesh"


def load_connection() -> dict | None:
    path = user_config_dir() / CONNECTION_FILE
    if not path.is_file():
        return None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError:
        return None
    source, keys = data.get("source"), data.get("trusted_keys")
    if isinstance(source, str) and isinstance(keys, list) and keys and all(isinstance(k, str) for k in keys):
        return {"source": source, "trusted_keys": keys}
    return None


def save_connection(source: str, trusted_keys: list[str]) -> Path:
    path = user_config_dir() / CONNECTION_FILE
    atomic_write(path, "# Remembered by `harness setup`. Public data only: a registry location and public keys.\n"
                 + yaml.safe_dump({"source": source, "trusted_keys": trusted_keys}, sort_keys=False))
    return path


def normalise_source(source: str, cwd: Path) -> str:
    """https URLs stay as they are; a local path becomes absolute so it works from any project."""
    if source.startswith("https://"):
        return source
    p = Path(source)
    return (p if p.is_absolute() else (cwd / p)).resolve().as_posix()


def project_key_from(root: Path) -> str:
    key = re.sub(r"[^a-z0-9-]+", "-", root.name.lower()).strip("-")[:64].strip("-")
    return key if re.fullmatch(r"[a-z0-9][a-z0-9\-]{1,63}", key) else "project"


def detect_adapters(root: Path) -> tuple[list[str], list[str]]:
    """Adapters for the coding agents this project or machine uses, and the evidence for each."""
    chosen, evidence = [], []
    for name, files in ADAPTER_FILES.items():
        hit = next((f for f in files if (root / f).exists()), None)
        if hit:
            chosen.append(name)
            evidence.append(f"{name} ({hit})")
    for name, command in ADAPTER_COMMANDS.items():
        if name not in chosen and shutil.which(command):
            chosen.append(name)
            evidence.append(f"{name} (`{command}` on PATH)")
    if not chosen:
        return list(DEFAULT_ADAPTERS), ["none found; using Claude Code and Codex"]
    return chosen, evidence


def policy_from_release(snap) -> tuple[list[str], list[str]]:
    """Every agent in the release (security first) and every non-baseline pack they use.

    Rule conditions then decide what applies from the project's facts; baseline packs always apply.
    """
    agents = sorted(snap.agents, key=lambda a: (a.role != "security", a.key))
    baseline = {p.key for p in snap.packs if p.layer == "baseline"}
    known = {p.key for p in snap.packs}
    packs = sorted({k for a in agents for k in a.packs if k in known} - baseline)
    return [a.key for a in agents], packs

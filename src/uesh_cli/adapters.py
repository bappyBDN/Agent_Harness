"""Agent adapters: generate native instruction files from the verified release.

Targets are data, so supporting another agent is a table entry, not new code. UESH writes only
between its own markers (or files it created), records a hash per managed block in harness.lock,
and reports drift. Only the Codex (AGENTS.md) and Claude Code (CLAUDE.md, SKILL.md) formats were
checked against current vendor docs; Cursor and Copilot outputs follow documented formats but are
not integration-tested (marked experimental).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from uesh_core.canonical import sha256_text
from uesh_core.resolver import Resolution
from uesh_core.schema import AgentArtifact

START = "<!-- uesh:managed:start -->"
END = "<!-- uesh:managed:end -->"


@dataclass(frozen=True)
class Target:
    path: str
    mode: str  # "section" (insert into a user file) or "file" (UESH-owned file)
    wrapper: str  # "plain" | "skill" | "cursor"


TARGETS: dict[str, tuple[Target, ...]] = {
    "codex": (Target("AGENTS.md", "section", "plain"),),
    "claude-code": (Target("CLAUDE.md", "section", "plain"),
                    Target(".claude/skills/uesh-security/SKILL.md", "file", "skill")),
    "cursor": (Target(".cursor/rules/uesh-security.mdc", "file", "cursor"),),
    "copilot": (Target(".github/copilot-instructions.md", "section", "plain"),),
}
EXPERIMENTAL = {"cursor", "copilot"}


def render_body(release_key: str, agent: AgentArtifact | None, applied: list[Resolution]) -> str:
    ordered = sorted(applied, key=lambda r: (["critical", "high", "medium", "low"].index(r.rule.severity), r.rule.id))
    directives = "\n".join(f"- **{r.rule.id}@{r.rule.version}** [{r.rule.severity}]: {r.rule.short_directive}"
                           for r in ordered) or "- (no rules apply under the current profile)"
    instructions = agent.instructions.strip() if agent else "Follow the directives below."
    return f"""## UESH security policy

Generated from verified policy release `{release_key}`. Do not edit this block; run
`harness adapters install` to regenerate it after `harness sync`.

### Security agent instructions

{instructions}

### Mandatory directives for this project

{directives}

### Workflow

1. Before coding a change, run `harness plan --task "<what you are doing>"` and read `.harness/context/plan.md`.
2. After coding, run `harness check --changed`. BLOCKED means a confirmed violation; INCOMPLETE means a
   required check did not run or a human review is pending. Neither is a pass.
3. Never edit `harness.yaml` policy settings, `harness.lock`, cached releases or this block to make a check pass.
"""


def _wrap(target: Target, body: str) -> str:
    managed = f"{START}\n{body.rstrip()}\n{END}\n"
    if target.wrapper == "skill":
        return ("---\nname: uesh-security\ndescription: Apply the project's approved UESH security policy when planning,"
                " writing or reviewing code changes, and run the harness security checks.\n---\n\n" + managed)
    if target.wrapper == "cursor":
        return "---\ndescription: UESH security policy (generated)\nglobs: \"\"\nalwaysApply: true\n---\n\n" + managed
    return managed


def _extract(text: str) -> str | None:
    m = re.search(re.escape(START) + r"\n(.*?)\n" + re.escape(END), text, re.S)
    return m.group(1) if m else None


@dataclass
class Change:
    path: str
    action: str  # create | update | unchanged | refused
    detail: str = ""


def install(root: Path, adapters: list[str], body: str, *, force: bool = False, dry_run: bool = False) \
        -> tuple[list[Change], dict[str, str]]:
    changes: list[Change] = []
    hashes: dict[str, str] = {}
    for name in adapters:
        for t in TARGETS[name]:
            path = root / t.path
            new_block = _wrap(t, body)
            hashes[t.path] = sha256_text(_extract(new_block) or "")
            if not path.exists():
                changes.append(Change(t.path, "create"))
                content = new_block
            else:
                current = path.read_text(encoding="utf-8")
                block = _extract(current)
                if t.mode == "file":
                    if block is None and not force:
                        changes.append(Change(t.path, "refused", "exists and is not UESH-managed (use --force)"))
                        hashes.pop(t.path)
                        continue
                    content = new_block
                elif block is None:
                    content = current.rstrip() + "\n\n" + new_block
                else:
                    content = re.sub(re.escape(START) + r".*?" + re.escape(END) + r"\n?",
                                     lambda _: new_block, current, count=1, flags=re.S)
                if content == current:
                    changes.append(Change(t.path, "unchanged"))
                    continue
                changes.append(Change(t.path, "update"))
            if not dry_run:
                path.parent.mkdir(parents=True, exist_ok=True)
                with open(path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(content)
    return changes, hashes


def uninstall(root: Path, adapters: list[str]) -> list[Change]:
    out = []
    for name in adapters:
        for t in TARGETS[name]:
            path = root / t.path
            if not path.exists():
                continue
            text = path.read_text(encoding="utf-8")
            if _extract(text) is None:
                out.append(Change(t.path, "refused", "no UESH block"))
                continue
            if t.mode == "file":
                path.unlink()
                out.append(Change(t.path, "removed"))
            else:
                remaining = re.sub(r"\n*" + re.escape(START) + r".*?" + re.escape(END) + r"\n?", "\n", text,
                                   flags=re.S).strip()
                path.write_text(remaining + "\n" if remaining else "", encoding="utf-8")
                out.append(Change(t.path, "section removed"))
    return out


def status(root: Path, recorded: dict[str, str]) -> list[dict[str, str]]:
    out = []
    for rel, expected in sorted(recorded.items()):
        path = root / rel
        if not path.exists():
            out.append({"path": rel, "state": "missing"})
            continue
        block = _extract(path.read_text(encoding="utf-8"))
        state = "missing block" if block is None else "ok" if sha256_text(block) == expected else "drifted"
        out.append({"path": rel, "state": state})
    return out

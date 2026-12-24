"""Agent adapters: generate native instruction files from the verified release.

Targets are data, so supporting another agent is a table entry, not new code. UESH writes only
between its own markers (or files it created), records a hash per managed block in harness.lock,
and reports drift. Only the Codex (AGENTS.md) and Claude Code (CLAUDE.md, SKILL.md) formats were
checked against current vendor docs; Cursor and Copilot outputs follow documented formats but are
not integration-tested (marked experimental).
"""

from __future__ import annotations

import os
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
                    Target(".claude/skills/uesh-policy/SKILL.md", "file", "skill")),
    "cursor": (Target(".cursor/rules/uesh-policy.mdc", "file", "cursor"),),
    "copilot": (Target(".github/copilot-instructions.md", "section", "plain"),),
}
EXPERIMENTAL = {"cursor", "copilot"}


SEVERITIES = ["critical", "high", "medium", "low"]
ROLE_USE = {
    "security": "any change; always for auth, secrets, input handling, dependencies and data access",
    "backend": "HTTP endpoints, request and response contracts, errors, pagination",
    "oop": "class and module design, refactoring, interfaces",
    "database": "schemas, migrations, queries, transactions",
    "system_design": "architecture and service boundaries",
    "frontend": "UI code",
    "ai_rag": "LLM calls, retrieval and agent tools",
}


def agent_rule_ids(snap, agent: AgentArtifact | None) -> set[str]:
    """Rule IDs covered by an agent's packs in this release."""
    if agent is None:
        return set()
    keys = set(agent.packs)
    return {ref.id for p in snap.packs if p.key in keys for ref in p.rules}


def rules_for_agent(snap, agent: AgentArtifact | None, applied: list[Resolution]) -> list[Resolution]:
    """The agent's own applicable rules plus every applicable mandatory rule (never dropped)."""
    ids = agent_rule_ids(snap, agent)
    return [r for r in applied if r.rule.id in ids or r.rule.is_mandatory] if agent else list(applied)


def _directives(rules: list[Resolution]) -> str:
    ordered = sorted(rules, key=lambda r: (SEVERITIES.index(r.rule.severity), r.rule.id))
    return "\n".join(f"- **{r.rule.id}@{r.rule.version}** [{r.rule.severity}, {r.effective_mode}]: "
                     f"{r.rule.short_directive}" for r in ordered)


def render_body(release_key: str, agents: list[AgentArtifact], applied: list[Resolution], snap=None) -> str:
    """One managed block: a section per enabled agent, then any applicable rule no agent covers."""
    sections, covered = [], set()
    for agent in agents:
        ids = agent_rule_ids(snap, agent) if snap is not None else {r.rule.id for r in applied}
        own = [r for r in applied if r.rule.id in ids]
        covered |= {r.rule.id for r in own}
        sections.append(f"""### {agent.name} (`{agent.key}@{agent.version}`, role: {agent.role})

{agent.instructions.strip()}

Directives this agent owns:

{_directives(own) or "- (none apply under the current profile)"}
""")
    rest = [r for r in applied if r.rule.id not in covered]
    if rest or not agents:
        sections.append("### Other applicable directives\n\n" + (_directives(rest) or "- (none)") + "\n")
    mandatory = [r for r in applied if r.rule.is_mandatory]
    first = agents[0].key if agents else "security-agent"
    pick = "\n".join(f"   - `{a.key}`: {ROLE_USE.get(a.role, a.name)}" for a in agents) or "   - (no agents enabled)"
    return f"""## UESH engineering and security policy

Generated from verified policy release `{release_key}`. Do not edit this block; run
`harness adapters install` to regenerate it after `harness sync`.

Mandatory directives ({len(mandatory)}) apply to every task, whichever agent is working.

{chr(10).join(sections)}
### Workflow

1. Pick the agent whose work this is:
{pick}
2. Before coding, run `harness plan --agent {first} --task "<what you are doing>" --paths <files>` (with the agent
   you picked) and read `.harness/context/plan.md`. Follow every directive in it.
3. After coding, run `harness check` and fix what it reports. PASS and WARN can be committed. BLOCKED means a
   confirmed violation; INCOMPLETE means a required check did not run or a human review is pending. Neither is a
   pass. UNVERIFIED rules had nothing that verified them; say so instead of claiming they hold.
4. Report the gate result honestly. Never edit `harness.yaml` policy settings, `harness.lock`, cached releases or
   this block to make a check pass, and never mark a human review as done yourself.
"""


def _wrap(target: Target, body: str) -> str:
    managed = f"{START}\n{body.rstrip()}\n{END}\n"
    if target.wrapper == "skill":
        return ("---\nname: uesh-policy\ndescription: This project's approved security and engineering rules. Use"
                " whenever you plan, write, refactor or review code in this repository, before you say a change is"
                " done: it lists the rules that apply and how to run `harness plan` before coding and `harness check`"
                " after.\n---\n\n" + managed)
    if target.wrapper == "cursor":
        return "---\ndescription: UESH engineering and security policy (generated)\nglobs: \"\"\nalwaysApply: true\n---\n\n" + managed
    return managed


def _extract(text: str) -> str | None:
    m = re.search(re.escape(START) + r"\n(.*?)\n" + re.escape(END), text, re.S)
    return m.group(1) if m else None


@dataclass
class Change:
    path: str
    action: str  # create | update | unchanged | refused
    detail: str = ""


def unsafe_path(root: Path, rel: str) -> str | None:
    """Why writing `rel` under `root` is unsafe, or None.

    A cloned repository can commit `AGENTS.md -> ~/.bashrc` or `.claude -> /somewhere`; following such a link would
    write (or delete) outside the project. Every existing part of the path must be a real file or folder that stays
    inside the project.
    """
    base = root.resolve()
    cur = root
    for part in Path(rel).parts:
        cur = cur / part
        if cur.is_symlink():
            return f"{cur.relative_to(root).as_posix()} is a symbolic link; refusing to follow it"
        if cur.exists() and not cur.resolve().is_relative_to(base):
            return f"{cur.relative_to(root).as_posix()} points outside the project"
    return None


def _write(path: Path, content: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)  # never through a link
    fd = os.open(path, flags, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)


def install(root: Path, adapters: list[str], body: str, *, force: bool = False, dry_run: bool = False) \
        -> tuple[list[Change], dict[str, str]]:
    changes: list[Change] = []
    hashes: dict[str, str] = {}
    for name in adapters:
        for t in TARGETS[name]:
            path = root / t.path
            problem = unsafe_path(root, t.path)
            if problem:
                changes.append(Change(t.path, "refused", problem))
                continue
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
                _write(path, content)
    return changes, hashes


def uninstall(root: Path, adapters: list[str]) -> list[Change]:
    out = []
    for name in adapters:
        for t in TARGETS[name]:
            path = root / t.path
            if not path.exists() and not path.is_symlink():
                continue
            problem = unsafe_path(root, t.path)
            if problem:
                out.append(Change(t.path, "refused", problem))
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
                _write(path, remaining + "\n" if remaining else "")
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

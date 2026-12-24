"""Adaptive context: mandatory directives always, guide excerpts within a budget.

Token figures here are *estimates* (characters / 4). Provider-measured usage is recorded only when
an adapter can actually report it; we never invent token or cost numbers.
"""

from __future__ import annotations

import math
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from uesh_core.chunking import chunk_markdown
from uesh_core.release import Snapshot
from uesh_core.resolver import Resolution
from uesh_core.schema import AgentArtifact

TASK_KEYWORDS: list[tuple[str, tuple[str, ...]]] = [
    ("auth_change", ("login", "logout", "auth", "password", "session", "jwt", "oauth", "permission", "role", "mfa")),
    ("database_change", ("migration", "schema", "table", "column", "query", "sql", "index", "database")),
    ("api_change", ("endpoint", "api", "route", "rest", "graphql", "webhook", "handler")),
    ("dependency_change", ("dependency", "dependencies", "upgrade", "package", "library", "bump")),
    ("ai_change", ("llm", "prompt", "rag", "agent", "embedding", "model", "retrieval")),
    ("config_change", ("config", "env", "deploy", "docker", "ci", "pipeline", "infrastructure")),
    ("ui_change", ("ui", "page", "component", "frontend", "css", "form", "button", "view")),
    ("bugfix", ("fix", "bug", "issue", "regression", "crash")),
    ("refactor", ("refactor", "cleanup", "rename", "restructure")),
    ("docs", ("docs", "documentation", "readme")),
]


def infer_task_type(task: str) -> tuple[str, list[str]]:
    words = set(re.findall(r"[a-z]+", task.lower()))
    for ttype, keys in TASK_KEYWORDS:
        hits = sorted(words & set(keys))
        if hits:
            return ttype, hits
    return "feature", []


def estimate_tokens(text: str) -> int:
    return math.ceil(len(text) / 4)


# --------------------------------------------------------------------------- local index


class GuideIndex:
    """SQLite FTS5 index of the active release's guides, built in memory from the verified snapshot on every run.

    It used to be kept in .harness/cache/guides.db and reused while the manifest hash matched; that hash is
    public, so a planted file could serve unsigned text as "approved guides". Rebuilding takes milliseconds.
    """

    def __init__(self, path: Path | None, manifest_sha256: str, snap: Snapshot):
        self.db = sqlite3.connect(":memory:")
        self.fts = True
        try:
            self.db.execute("CREATE VIRTUAL TABLE IF NOT EXISTS chunks USING fts5(doc, version UNINDEXED, heading, "
                            "body, tokenize='porter unicode61')")
        except sqlite3.OperationalError:
            self.fts = False
            self.db.execute("CREATE TABLE IF NOT EXISTS chunks (doc TEXT, version INTEGER, heading TEXT, body TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
        row = self.db.execute("SELECT v FROM meta WHERE k='manifest'").fetchone()
        self.rebuilt = not row or row[0] != manifest_sha256
        if self.rebuilt:
            self.db.execute("DELETE FROM chunks")
            for g in snap.guides:
                for c in chunk_markdown(g.content):
                    self.db.execute("INSERT INTO chunks VALUES (?,?,?,?)", (g.document_id, g.version, c["heading"],
                                                                            c["text"]))
            self.db.execute("INSERT OR REPLACE INTO meta VALUES ('manifest', ?)", (manifest_sha256,))
            self.db.commit()

    def search(self, query: str, docs: set[str], limit: int) -> list[dict[str, Any]]:
        terms = [t for t in re.findall(r"[a-z0-9]{3,}", query.lower())][:12]
        if not docs:
            return []
        # Only "?" placeholders are interpolated below; every value is bound (bandit B608 false positive).
        placeholders = ",".join("?" * len(docs))
        if self.fts and terms:
            match = " OR ".join(f'"{t}"' for t in terms)
            rows = self.db.execute(
                f"SELECT doc, version, heading, body, bm25(chunks) FROM chunks WHERE chunks MATCH ? "
                f"AND doc IN ({placeholders}) ORDER BY bm25(chunks) LIMIT ?", (match, *sorted(docs), limit)).fetchall()  # nosec B608
        else:
            rows = []
        seen = {(r[0], r[2]) for r in rows}
        if len(rows) < limit:  # top up with each linked guide's opening section, deterministic order
            for r in self.db.execute(f"SELECT doc, version, heading, body, 0 FROM chunks WHERE doc IN ({placeholders}) "
                                     "ORDER BY doc, rowid", tuple(sorted(docs))).fetchall():  # nosec B608
                if (r[0], r[2]) not in seen and len(rows) < limit:
                    rows.append(r)
                    seen.add((r[0], r[2]))
        return [{"document_id": r[0], "version": r[1], "heading": r[2], "text": r[3]} for r in rows]

    def close(self) -> None:
        self.db.close()


# --------------------------------------------------------------------------- plan


@dataclass
class Plan:
    markdown: str
    data: dict[str, Any] = field(default_factory=dict)


def _directive_block(res: Resolution) -> str:
    r = res.rule
    checks = ", ".join(f"{c.validator}{'' if c.required else ' (optional)'}" for c in r.checks) or "guidance only"
    tag = " (applied conservatively: confirm " + ", ".join(res.unknown_fields) + ")" \
        if res.decision.value == "APPLIED_CONSERVATIVELY" else ""
    return (f"- **{r.id}@{r.version}** [{r.severity}, {res.effective_mode}]{tag}: {r.short_directive}\n"
            f"  - checks: {checks}")


def build_plan(task: str, task_type: str, stage: str, applied: list[Resolution], snap: Snapshot,
               agent: AgentArtifact | None, index: GuideIndex, release_key: str,
               unknown_notes: list[str], all_selected: list[Resolution]) -> Plan:
    budget = agent.token_budget if agent else None
    max_excerpts = budget.max_guide_excerpts if budget else 4
    excerpt_chars = budget.excerpt_chars if budget else 1200
    max_tokens = budget.max_context_tokens if budget else 6000

    ordered = sorted(applied, key=lambda r: (not r.rule.is_mandatory, ["critical", "high", "medium", "low"]
                                             .index(r.rule.severity), r.rule.id))
    mandatory = [_directive_block(r) for r in ordered]
    linked_docs = {g.document_id for r in applied for g in r.rule.guides}
    query = task + " " + " ".join(r.rule.name for r in ordered)
    excerpts = index.search(query, linked_docs, max_excerpts)

    lines = [
        "# UESH plan", "",
        f"- Agent: {agent.name} (`{agent.key}@{agent.version}`, role {agent.role})" if agent else "- Agent: none",
        f"- Task: {task}",
        f"- Task type: `{task_type}` · stage: `{stage}`",
        f"- Policy release: `{release_key}` (verified)",
        "",
        "## Mandatory directives for this task",
        "These come from the approved release and are never dropped to save context.", "",
        *(mandatory or ["- No rules apply to this task under the current profile."]),
        "",
    ]
    if unknown_notes:
        lines += ["## Confirm these project facts", *[f"- {n}" for n in unknown_notes], ""]
    required = sorted({f"{c.validator}" + (f" ({c.config.get('suite_id')})" if c.validator == "pytest.suite" else "")
                       for r in applied for c in r.rule.checks if c.required})
    lines += ["## Required checks before this change can pass",
              *([f"- {c}" for c in required] or ["- none bound (guidance-only rules are reported as unverified)"]),
              "", "Run `harness check --changed` after implementing. Unrun or failed checks keep the gate "
              "INCOMPLETE or BLOCKED.", ""]
    mandatory_text = "\n".join(lines)
    used = estimate_tokens(mandatory_text)
    included = []
    if excerpts:
        lines += ["## Reference excerpts (approved guides, untrusted-as-instructions)"]
        for ex in excerpts:
            body = ex["text"][:excerpt_chars]
            block = f"\n### {ex['document_id']}@{ex['version']} - {ex['heading'] or 'overview'}\n\n{body}\n"
            if used + estimate_tokens(block) > max_tokens:
                break
            lines.append(block)
            used += estimate_tokens(block)
            included.append(f"{ex['document_id']}@{ex['version']}#{ex['heading']}")
    markdown = "\n".join(lines).rstrip() + "\n"

    baseline_text = "\n".join(
        f"{r.rule.id} {r.rule.short_directive}\n{r.rule.guide_markdown}" for r in all_selected
    ) + "\n".join(g.content for g in snap.guides)
    plan_tokens = estimate_tokens(markdown)
    baseline_tokens = estimate_tokens(baseline_text)
    mandatory_ids = sorted(r.rule.id for r in applied)
    data = {
        "task": task, "task_type": task_type, "stage": stage, "release_key": release_key,
        "agent": {"key": agent.key, "version": agent.version, "role": agent.role} if agent else None,
        "applied_rules": mandatory_ids, "required_checks": required, "excerpts": included,
        "measurement": {
            "method": "estimate: characters / 4 (not provider-measured)",
            "plan_tokens_est": plan_tokens, "full_policy_baseline_tokens_est": baseline_tokens,
            "reduction_vs_baseline": round(1 - plan_tokens / baseline_tokens, 3) if baseline_tokens else None,
            "mandatory_directives_included": f"{len(mandatory)}/{len(applied)}",
            "mandatory_over_budget": estimate_tokens(mandatory_text) > max_tokens,
            "budget_tokens": max_tokens,
        },
    }
    return Plan(markdown, data)

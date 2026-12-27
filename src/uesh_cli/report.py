"""Evidence report rendering (JSON is the source of truth; Markdown is a view of it)."""

from __future__ import annotations

from typing import Any

LIMITATIONS = (
    "This report covers only the rules, files and checks listed. Pattern scanners have false positives and "
    "negatives; a PASS means every applicable required check executed successfully with no unresolved blocking "
    "finding for the evaluated scope. It is not proof that the software is secure."
)

def cell(value: Any) -> str:
    """Tool output is untrusted text: keep it inside its table cell."""
    return str(value if value is not None else "").replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


ICON = {"PASS": "PASS", "WARN": "WARN", "INCOMPLETE": "INCOMPLETE", "BLOCKED": "BLOCKED"}


def to_markdown(r: dict[str, Any]) -> str:
    unverified = [f"{o['rule_id']}@{o['version']}" for o in r["rule_outcomes"]
                  if o.get("display_status") == "UNVERIFIED"]
    lines = [
        f"# UESH security report - {ICON[r['gate']]}",
        "",
        f"- Run: `{r['run_id']}` at {r['completed_at']}",
        f"- Project: `{r['project_key']}`",
        f"- Policy release: `{r['policy']['release_key']}` (manifest `{r['policy']['manifest_sha256'][:16]}...`, "
        f"key `{r['policy']['key_fingerprint']}`)",
        f"- Scope: {r['scope']['mode']} - {r['scope']['file_count']} file(s), diff hash `{r['scope']['diff_hash'][:16]}`",
        "",
        "## Gate",
        "",
        f"**{r['gate']}** - {r['gate_explanation']}",
        "",
        *([f"{len(unverified)} applicable rule(s) were not verified by any check in this run "
           f"(guidance-only, or nothing in scope): {', '.join(unverified)}.", ""] if unverified else []),
        "## Rule outcomes",
        "",
        "| Rule | Severity | Decision | Outcome | Evidence / reasons |",
        "|---|---|---|---|---|",
    ]
    for o in r["rule_outcomes"]:
        why = "; ".join(o["reasons"]) or ("verified by " + ", ".join(o["verified_by"]) if o["verified_by"] else "")
        status = o.get("display_status", o["status"])
        lines.append(f"| {o['rule_id']}@{o['version']} | {o['severity']} | {o['decision']} | {status} | {cell(why)} |")
    lines += ["", "## Checks", "", "| Validator | Tool version | Status | Detail |", "|---|---|---|---|"]
    for c in r["checks"]:
        lines.append(f"| {c['validator']} | {c['tool_version'] or '-'} | {c['status']} | {cell(c['message'])} |")
    lines += ["", f"## Findings ({len(r['findings'])})", ""]
    if r["findings"]:
        lines += ["| Rule | Location | Tool rule | Status | Message |", "|---|---|---|---|---|"]
        for f in r["findings"]:
            loc = f"{f['location']['path']}:{f['location']['line']}" if f["location"]["line"] else f["location"]["path"]
            lines.append(f"| {f['rule_id']} | `{cell(loc)}` | {cell(f['tool_rule_id'])} | {f['status']} | {cell(f['message'])} |")
    else:
        lines.append("No findings from the checks that ran.")
    skipped = [x for x in r["resolutions"] if x["decision"] in ("UNKNOWN_NOT_APPLIED", "DISABLED_BY_PROJECT")]
    if skipped or r["warnings"]:
        lines += ["", "## Attention", ""]
        for x in skipped:
            lines.append(f"- {x['rule_id']}@{x['version']}: {x['decision']} - {x['reason']}")
        for w in r["warnings"]:
            lines.append(f"- {w}")
    lines += ["", "## AI review (advisory - not part of the gate)", "", *_ai_review(r.get("ai_review") or {}),
              "", "## Limitations", "", LIMITATIONS, ""]
    return "\n".join(lines)


def _ai_review(a: dict[str, Any]) -> list[str]:
    out = [f"**{a.get('status', 'NOT_RUN')}** - {cell(a.get('message', ''))}", "", cell(a.get("note", ""))]
    if a.get("status") in (None, "NOT_RUN") and not a.get("runner"):
        return out
    tokens, cost = a.get("tokens") or {}, a.get("cost_usd") or {}
    out += ["", f"- Runner: `{cell(a.get('runner'))}` {cell(a.get('runner_version') or '')}"
                + ("" if a.get("runner_verified") else " (command line not verified against a real install)"),
            f"- Network: {cell(a.get('network_isolation'))}",
            f"- Tokens: {tokens.get('input')} in / {tokens.get('output')} out ({cell(tokens.get('source'))})",
            f"- Cost: {cost.get('value') if cost.get('value') is not None else 'unavailable'} "
            f"({cell(cost.get('source'))})"]
    if a.get("findings"):
        out += ["", "| Rule | Location | Confidence | Concern (advisory) |", "|---|---|---|---|"]
        for f in a["findings"]:
            loc = f"{f.get('path')}:{f.get('line')}" if f.get("line") else (f.get("path") or "-")
            out.append(f"| {cell(f['rule_id'])} | `{cell(loc)}` | {cell(f['confidence'])} | {cell(f['message'])} |")
    return out

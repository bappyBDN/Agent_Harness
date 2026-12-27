"""AgentRunner: run a local agent CLI on the review packet, inside hard budgets. Advisory only.

What this guarantees, in order (any refusal sends nothing, and the result is NOT_RUN):

1. Network: ``none`` (default) runs the agent in a Linux network namespace (``unshare``). Where that cannot be
   set up - Windows, macOS, or Linux without unprivileged user namespaces - the review is refused instead of
   running with network access. ``allow`` needs ``--network allow`` *and* ``agent.remote_model_allowed: true``.
2. Input budget: the packet is estimated (characters / 4) before anything starts; over the cap, nothing is sent.
3. Secrets: the packet is scanned with the pinned gitleaks first. A potential secret, or no way to scan, refuses.
4. The agent runs from an empty temporary folder, receives the packet on stdin, with a minimal environment (only
   its own login variables), all tools disabled where the CLI supports it, and no shell.
5. Time and output: the process tree is killed when the time budget or the output byte cap is exceeded
   (CHECK_ERROR). Reported cost or output tokens above the caps are CHECK_ERROR too.
6. The reply must be the required JSON object; anything else is CHECK_ERROR. A valid reply is ADVISORY_PASS or
   ADVISORY_WARN and never changes the gate.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from uesh_core.agent_review import (CHAR_ESTIMATE, REPLY_INSTRUCTIONS, AdvisoryStatus, AgentReview, Budget, ReplyError,
                                    advisory_status, estimate_tokens, not_run, parse_reply, scrub_secrets)
from uesh_core.gate import CheckStatus

from .config import HarnessConfig
from .runners import Scope, _min_env, run, run_gitleaks

NETWORK_MODES = ("none", "allow")


@dataclass
class Parsed:
    text: str
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None
    error: str | None = None
    reported_by_cli: bool = False  # the error came from the CLI's own result (e.g. its budget stop)


def _parse_claude(stdout: str) -> Parsed:
    """`claude -p --output-format json` prints one result object with usage and total_cost_usd."""
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return Parsed("", error="the agent did not print a JSON result")
    if not isinstance(data, dict):
        return Parsed("", error="the agent printed an unexpected result")
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    inp = [usage.get(k) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")]
    input_tokens = sum(int(x) for x in inp if isinstance(x, (int, float))) if any(
        isinstance(x, (int, float)) for x in inp) else None
    out = usage.get("output_tokens")
    cost = data.get("total_cost_usd")
    parsed = Parsed(str(data.get("result") or ""), input_tokens,
                    int(out) if isinstance(out, (int, float)) else None,
                    float(cost) if isinstance(cost, (int, float)) else None)
    subtype = str(data.get("subtype") or "")
    if data.get("is_error") or (subtype and subtype != "success"):
        reason = "cost budget reached (claude stopped)" if "budget" in subtype else (subtype or "error")
        parsed.error, parsed.reported_by_cli = f"the agent CLI reported an error: {reason}", True
    return parsed


def _parse_plain(stdout: str) -> Parsed:
    return Parsed(stdout)


@dataclass(frozen=True)
class RunnerSpec:
    name: str
    binary: str
    # True only if this argv was checked against the real CLI's own --help on a development machine.
    verified: bool
    args: Callable[[Budget], list[str]]
    auth_env: tuple[str, ...]
    parse: Callable[[str], Parsed]
    extra_env: Callable[[Budget], dict[str, str]] = lambda b: {}
    enforces_cost: bool = False  # the CLI itself stops at the cost cap

    def to_dict(self) -> dict[str, object]:
        return {"name": self.name, "binary": self.binary, "argv_verified": self.verified,
                "enforces_cost_cap": self.enforces_cost}


RUNNERS: dict[str, RunnerSpec] = {
    # Flags checked against `claude --help` (Claude Code 2.1.358): print mode, JSON result with usage and cost,
    # no tools at all, no customisations (CLAUDE.md, hooks, plugins, MCP servers), no saved session, and a hard
    # spending cap enforced by the CLI.
    "claude": RunnerSpec(
        "claude", "claude", True,
        lambda b: ["-p", "--output-format", "json", "--tools", "", "--safe-mode", "--strict-mcp-config",
                   "--no-session-persistence", "--max-budget-usd", f"{b.max_cost_usd:.2f}"],
        ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL", "CLAUDE_CONFIG_DIR",
         "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "AWS_PROFILE", "AWS_REGION",
         "ANTHROPIC_VERTEX_PROJECT_ID", "CLOUD_ML_REGION"),
        _parse_claude,
        lambda b: {"CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(b.max_output_tokens),
                   "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"},
        enforces_cost=True,
    ),
    # NOT verified: codex is not installed where this was written. Read-only sandbox, prompt on stdin; the final
    # message is taken from stdout. Tokens are estimated, and the cost cap is enforced only through the input
    # and output caps (codex reports no cost here).
    "codex": RunnerSpec(
        "codex", "codex", False,
        lambda b: ["exec", "--sandbox", "read-only", "--skip-git-repo-check", "-"],
        ("OPENAI_API_KEY", "CODEX_HOME"),
        _parse_plain,
    ),
}


def resolve_agent(spec: RunnerSpec) -> list[str] | None:
    """UESH_AGENT_<NAME>_BIN (absolute path), else the CLI on PATH (absolute only, never the current folder)."""
    override = os.environ.get(f"UESH_AGENT_{spec.name.upper()}_BIN", "").strip()
    if override:
        p = Path(override)
        return [str(p)] if p.is_absolute() and p.is_file() else None
    found = shutil.which(spec.binary)
    return [found] if found and Path(found).is_absolute() else None


# --------------------------------------------------------------------------- network isolation

def network_isolation(mode: str) -> tuple[list[str] | None, str, str | None]:
    """(argv prefix, label, problem). A None prefix means the requested mode cannot be honoured on this host."""
    if mode == "allow":
        return [], "none (network allowed by --network allow)", None
    if mode != "none":
        return None, "unavailable", f"unknown network mode {mode!r}"
    if sys.platform.startswith("linux"):
        unshare = shutil.which("unshare")
        if not unshare:
            return None, "unavailable", "`unshare` (util-linux) is not installed"
        prefix = [unshare, "--user", "--map-root-user", "--net", "--"]
        probe = run([*prefix, "true"], Path(tempfile.gettempdir()), 20)
        if probe.returncode == 0:
            return prefix, "linux network namespace (no network)", None
        return None, "unavailable", ("`unshare` could not create a network namespace (unprivileged user namespaces "
                                     f"may be disabled): {scrub_secrets(probe.stderr.strip())[:160]}")
    return None, "unavailable", f"no-network execution is not supported on {sys.platform}"


# --------------------------------------------------------------------------- capped execution

@dataclass
class Capped:
    returncode: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    over_output: bool = False
    error: str | None = None
    notes: list[str] | None = None  # e.g. "input not fully delivered"; kept for the message, never hidden


def _kill_tree(p: subprocess.Popen) -> list[str]:
    """Kill the process and its children. Returns the problems met (a process that already exited is not one)."""
    problems: list[str] = []
    if p.poll() is not None:
        return problems
    try:
        if os.name == "nt":
            taskkill = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "taskkill.exe"
            subprocess.run([str(taskkill), "/T", "/F", "/PID", str(p.pid)], capture_output=True, timeout=30,
                           shell=False)
        else:
            os.killpg(p.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError) as exc:
        problems.append(f"tree kill failed: {exc}")
    try:
        p.kill()
    except OSError as exc:
        if p.poll() is None:
            problems.append(f"kill failed: {exc}")
    return problems


def run_capped(argv: list[str], stdin_text: str, cwd: Path, env: dict[str, str], timeout: int,
               max_output_bytes: int) -> Capped:
    """Run with a hard wall-clock limit and a hard stdout size limit; either kills the whole process tree."""
    assert isinstance(argv, list) and all(isinstance(a, str) for a in argv)
    kwargs: dict[str, object] = {}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    start = time.monotonic()
    try:
        p = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, shell=False, **kwargs)  # type: ignore[call-overload]
    except OSError as exc:
        return Capped(None, "", "", 0, error=f"could not start: {exc.strerror}")
    out, err = bytearray(), bytearray()
    over = threading.Event()
    problems: list[str] = []

    def pump(stream, buf: bytearray, cap: int, keep_tail: bool) -> None:
        while True:
            chunk = stream.read1(65536)
            if not chunk:
                return
            buf.extend(chunk)
            if len(buf) > cap:
                if keep_tail:
                    del buf[:-cap]
                else:
                    over.set()
                    problems.extend(_kill_tree(p))
                    return

    def feed() -> None:
        try:
            p.stdin.write(stdin_text.encode("utf-8"))
            p.stdin.close()
        except (BrokenPipeError, OSError) as exc:  # the agent stopped reading: its exit status will say why
            problems.append(f"input not fully delivered: {exc.__class__.__name__}")

    threads = [threading.Thread(target=pump, args=(p.stdout, out, max_output_bytes, False), daemon=True),
               threading.Thread(target=pump, args=(p.stderr, err, 64_000, True), daemon=True),
               threading.Thread(target=feed, daemon=True)]
    for t in threads:
        t.start()
    timed_out = False
    try:
        p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        problems.extend(_kill_tree(p))
        try:
            p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            problems.append("the agent did not exit 30s after being killed")
    for t in threads:
        t.join(timeout=5)
    return Capped(p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"),
                  int((time.monotonic() - start) * 1000), timed_out, over.is_set(),
                  "; ".join(problems) if problems and (timed_out or over.is_set()) and p.poll() is None else None,
                  problems)


# --------------------------------------------------------------------------- review

def _packet_secrets(cfg: HarnessConfig, packet: str) -> tuple[bool | None, str]:
    """(True: secrets found / False: clean / None: could not scan, message)."""
    tmp = Path(tempfile.mkdtemp(prefix="uesh-packet-"))
    try:
        (tmp / "packet.md").write_text(packet, encoding="utf-8")
        raw = run_gitleaks(cfg, Scope(tmp, ["packet.md"], "full"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if raw.status == CheckStatus.PASS:
        return False, ""
    if raw.status == CheckStatus.FAIL:
        return True, f"{len(raw.findings)} potential secret(s)"
    return None, raw.message


def _agent_env(spec: RunnerSpec, budget: Budget) -> dict[str, str]:
    env = _min_env()
    env.update({k: v for k, v in os.environ.items() if k in spec.auth_env})
    env.update(spec.extra_env(budget))
    return env


def _version(argv0: list[str]) -> str | None:
    p = run([*argv0, "--version"], Path(tempfile.gettempdir()), 30)
    m = re.search(r"(\d+\.\d+(\.\d+)?)", (p.stdout or "") + (p.stderr or ""))
    return m.group(1) if m else None


def run_agent_review(cfg: HarnessConfig, runner: str, packet: str, diff_hash: str | None, budget: Budget,
                     network: str = "none", *, command: list[str] | None = None,
                     spec: RunnerSpec | None = None) -> AgentReview:
    """Run one advisory review. ``command``/``spec`` replace the CLI lookup (tests use a fake agent)."""
    budget = budget.clamped()
    spec = spec or RUNNERS.get(runner)
    if spec is None:
        return not_run(f"unknown agent runner {runner!r} (choose from {', '.join(RUNNERS)})", runner,
                       diff_hash=diff_hash, budget=budget)
    base = {"diff_hash": diff_hash, "budget": budget, "runner_verified": spec.verified}
    if network == "allow" and not cfg.agent.remote_model_allowed:
        return not_run("network access was requested, but harness.yaml has agent.remote_model_allowed: false; "
                       "nothing was sent", runner, network_isolation="refused", **base)
    prefix, label, problem = network_isolation(network)
    if prefix is None:
        return not_run(f"no-network mode is unavailable here: {problem}. Nothing was sent. To use a hosted model "
                       "instead, set agent.remote_model_allowed: true and pass --network allow.", runner,
                       network_isolation=label, **base)
    argv0 = command or resolve_agent(spec)
    if not argv0:
        return not_run(f"{spec.binary} not found (install it, or set UESH_AGENT_{spec.name.upper()}_BIN to its "
                       "absolute path)", runner, network_isolation=label, **base)
    prompt = packet.rstrip() + "\n\n" + REPLY_INSTRUCTIONS + "\n"
    est_in = estimate_tokens(prompt)
    if est_in > budget.max_input_tokens:
        return not_run(f"the packet is ~{est_in} tokens (estimate), over the {budget.max_input_tokens}-token input "
                       "budget; nothing was sent (lower --max-diff-kb or raise --max-input-tokens)", runner,
                       network_isolation=label, input_tokens=est_in, token_source=CHAR_ESTIMATE, **base)
    secrets, note = _packet_secrets(cfg, packet)
    if secrets is None:
        return not_run(f"could not confirm the packet is free of secrets ({note}); nothing was sent", runner,
                       network_isolation=label, **base)
    if secrets:
        return not_run(f"the review packet contains {note} (gitleaks); nothing was sent. Resolve SEC-SECRET-001 "
                       "first", runner, network_isolation=label, **base)

    version = _version(argv0) if command is None else None
    work = Path(tempfile.mkdtemp(prefix="uesh-agent-"))  # empty: the agent sees no project files
    max_bytes = budget.max_output_tokens * 6 + 16_384  # ~4 characters per token, plus the CLI's JSON envelope
    try:
        proc = run_capped([*prefix, *argv0, *spec.args(budget)], prompt, work, _agent_env(spec, budget),
                          budget.timeout_seconds, max_bytes)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    common = {**base, "runner_version": version, "network_isolation": label, "duration_ms": proc.duration_ms}

    def error(message: str, parsed: Parsed | None = None) -> AgentReview:
        r = AgentReview(AdvisoryStatus.CHECK_ERROR, runner, message, **common)
        if parsed is not None and (parsed.input_tokens is not None or parsed.output_tokens is not None):
            r.input_tokens, r.output_tokens, r.token_source = parsed.input_tokens, parsed.output_tokens, \
                "provider_reported"
        if parsed is not None and parsed.cost_usd is not None:
            r.cost_usd, r.cost_source = parsed.cost_usd, "provider_reported"
        return r

    if proc.timed_out:
        return error(f"time budget of {budget.timeout_seconds}s exceeded; the agent was stopped and nothing it "
                     "printed was used" + (f" ({proc.error})" if proc.error else ""))
    if proc.over_output:
        return error(f"output budget exceeded (more than ~{budget.max_output_tokens} tokens); the agent was "
                     "stopped and its reply discarded")
    if proc.error:
        return error(f"{spec.binary}: {proc.error}")
    parsed = spec.parse(proc.stdout)
    if proc.returncode != 0 and not parsed.reported_by_cli:
        tail = scrub_secrets(proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "")[:200]
        return error(f"{spec.binary} exited {proc.returncode}" + (f": {tail}" if tail else ""), parsed)
    if parsed.error:
        return error(parsed.error, parsed)
    if parsed.cost_usd is not None and parsed.cost_usd > budget.max_cost_usd:
        return error(f"cost cap exceeded: the CLI reported ${parsed.cost_usd:.4f} against a ${budget.max_cost_usd:.2f}"
                     " cap; the reply was discarded", parsed)
    if parsed.output_tokens is not None and parsed.output_tokens > budget.max_output_tokens:
        return error(f"output budget exceeded: {parsed.output_tokens} tokens reported against "
                     f"{budget.max_output_tokens}; the reply was discarded", parsed)
    try:
        verdict, findings = parse_reply(parsed.text)
    except ReplyError as exc:
        return error(f"{exc}; nothing from the reply was used", parsed)
    review = AgentReview(advisory_status(verdict, findings), runner,
                         "no concerns raised" if verdict == "pass" and not findings else
                         f"{len(findings)} advisory concern(s) raised", findings=findings, **common)
    if parsed.input_tokens is not None and parsed.output_tokens is not None:
        review.input_tokens, review.output_tokens, review.token_source = parsed.input_tokens, \
            parsed.output_tokens, "provider_reported"
    else:
        review.input_tokens, review.output_tokens, review.token_source = est_in, estimate_tokens(parsed.text), \
            CHAR_ESTIMATE
    if parsed.cost_usd is not None:
        review.cost_usd, review.cost_source = parsed.cost_usd, "provider_reported"
    return review

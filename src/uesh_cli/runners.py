"""Trusted validator runners.

Every tool runs as a fixed argv list (never a shell string) on a staged copy of the in-scope
files, with a timeout, bounded output and a minimal environment. Anything other than a clean,
parsed execution is CHECK_ERROR or NOT_RUN - never PASS.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from uesh_core.agent_review import scrub_secrets
from uesh_core.canonical import sha256_bytes
from uesh_core.conditions import glob_match
from uesh_core.gate import CheckResult, CheckStatus, Finding, check_key
from uesh_core.schema import CheckBinding
from uesh_core.validators_catalog import CATALOG

from .config import HarnessConfig

RULESET_DIR = Path(__file__).parent / "rulesets"
PY_EXT = (".py",)
JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
MAX_OUTPUT = 20 * 1024 * 1024


def _min_env() -> dict[str, str]:
    keep = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE", "APPDATA",
            "LOCALAPPDATA", "COMSPEC", "PATHEXT", "LANG", "LC_ALL",
            # network settings the dependency audits need behind a company proxy or TLS-inspecting gateway
            "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
            "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS")
    env = {k: v for k, v in os.environ.items() if k in keep}
    env.update({"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONIOENCODING": "utf-8", "NO_COLOR": "1", "npm_config_update_notifier": "false",
                "npm_config_fund": "false"})
    return env


@dataclass
class Proc:
    returncode: int | None
    stdout: str
    stderr: str
    duration_ms: int
    error: str | None = None


def run(argv: list[str], cwd: Path, timeout: int) -> Proc:
    assert isinstance(argv, list) and all(isinstance(a, str) for a in argv)
    start = time.monotonic()
    try:
        res = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=timeout, env=_min_env(), shell=False,
                             stdin=subprocess.DEVNULL)
        out = res.stdout[:MAX_OUTPUT].decode("utf-8", "replace")
        err = res.stderr[:MAX_OUTPUT].decode("utf-8", "replace")
        return Proc(res.returncode, out, err, int((time.monotonic() - start) * 1000))
    except subprocess.TimeoutExpired:
        return Proc(None, "", "", int((time.monotonic() - start) * 1000), f"timed out after {timeout}s")
    except OSError as exc:
        return Proc(None, "", "", int((time.monotonic() - start) * 1000), f"could not start: {exc.strerror}")


# --------------------------------------------------------------------------- tools


TOOLS_DIR_ENV = "UESH_TOOLS_DIR"
# The harness's own pinned scanners (`.tools/` beside its source, see docs/operations.md). Never the project's:
# a cloned repository must not be able to supply its own "scanner".
BUNDLED_TOOLS_DIR = Path(__file__).resolve().parents[2] / ".tools"


def _in_tools_dir(root: Path, name: str) -> str | None:
    exe = name + ".exe" if os.name == "nt" else name
    for candidate in (root / "bin" / exe, root / "venv" / "Scripts" / exe, root / "venv" / "bin" / exe, root / exe):
        if candidate.is_file():
            return str(candidate)
    return None


# Tools whose output decides checks. A path to one of them in harness.yaml must not lead into the project being
# checked (a pull request could add its own "scanner" that always reports clean). `python` (for test suites) may
# be the project's own virtualenv: running the project's tests executes project code by definition.
SCANNERS = frozenset({"gitleaks", "semgrep", "bandit", "pip-audit", "npm"})


def _inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


def locate_tool(cfg: HarnessConfig, name: str, root: Path | None = None) -> tuple[str | None, str | None]:
    """(path, note). Order: harness.yaml `tools:`, UESH_TOOLS_DIR, the harness's own .tools/, then PATH.

    In CI trust mode (UESH_TRUSTED_KEYS set) harness.yaml belongs to the pull request, so its scanner paths are
    ignored and scanners come only from the runner's own folders and PATH.
    """
    from .config import trusted_keys_override

    configured = cfg.tools.get(name)  # type: ignore[arg-type]
    if configured and not (name in SCANNERS and trusted_keys_override() is not None):
        p = Path(configured)
        if name in SCANNERS and not p.is_absolute():
            return None, f"harness.yaml tools.{name} must be an absolute path outside the project (refused)"
        if name in SCANNERS and root is not None and _inside(p, root):
            return None, f"harness.yaml tools.{name} points inside the project being checked (refused)"
        return (str(p), None) if p.is_file() else (None, f"harness.yaml tools.{name} does not exist")
    for root_dir in (os.environ.get(TOOLS_DIR_ENV), BUNDLED_TOOLS_DIR):
        if root_dir and Path(root_dir).is_absolute():
            found_in_dir = _in_tools_dir(Path(root_dir), name)
            if found_in_dir:
                return found_in_dir, None
    found = shutil.which(name)
    if found and not Path(found).is_absolute():
        return None, "resolved from the current folder (refused)"  # Windows: a project could plant a "scanner"
    if found and name in SCANNERS and root is not None and _inside(Path(found), root):
        return None, f"{name} on PATH is inside the project being checked (refused)"
    return found, None


def resolve_tool(cfg: HarnessConfig, name: str, root: Path | None = None) -> str | None:
    return locate_tool(cfg, name, root)[0]


def tool_version(path: str, name: str) -> str | None:
    args = {"gitleaks": ["version"]}.get(name, ["--version"])
    p = run([path, *args], Path.cwd(), 60)
    m = re.search(r"(\d+\.\d+(\.\d+)?)", (p.stdout or "") + (p.stderr or ""))
    return m.group(1) if m else None


def _version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


# --------------------------------------------------------------------------- staging


@dataclass
class Scope:
    root: Path
    files: list[str]  # repository-relative POSIX paths
    mode: str  # "changed" | "full"
    skipped: list[str] = field(default_factory=list)

    def matching(self, exts: tuple[str, ...]) -> list[str]:
        return [f for f in self.files if f.lower().endswith(exts)]


def build_scope(root: Path, cfg: HarnessConfig, paths: list[str], mode: str) -> Scope:
    files, skipped = [], []
    for rel in sorted(set(paths)):
        if any(glob_match(rel, pat) for pat in cfg.scan.exclude):
            continue
        p = root / rel
        if not p.is_file() or p.is_symlink():
            continue
        if p.stat().st_size > cfg.scan.max_file_bytes:
            skipped.append(f"{rel} (larger than {cfg.scan.max_file_bytes} bytes)")
            continue
        files.append(rel)
    return Scope(root, files, mode, skipped)


class Stage:
    """Copy in-scope files into a private temp dir so tools see exactly the scope and nothing else."""

    # Scanner configuration and suppression files a project could use to switch its own checks off.
    CONTROL_FILES = {".gitleaks.toml", ".gitleaksignore", ".semgrepignore", ".semgrep.yml", ".semgrep.yaml",
                     ".bandit", ".gitleaks.yml", ".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf", "pip.ini", ".pypirc"}

    def __init__(self, scope: Scope, files: list[str]):
        self.dir = Path(tempfile.mkdtemp(prefix="uesh-scan-"))
        for rel in files:
            if rel.rsplit("/", 1)[-1].lower() in self.CONTROL_FILES:
                continue
            dest = self.dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(scope.root / rel, dest)

    def rel(self, path: str) -> str:
        p = Path(path)
        try:
            return p.resolve().relative_to(self.dir.resolve()).as_posix()
        except ValueError:
            return path.replace("\\", "/")

    def close(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)


# --------------------------------------------------------------------------- executions


@dataclass
class RawRun:
    status: CheckStatus
    version: str | None
    message: str
    duration_ms: int
    findings: list[Finding]
    files_scanned: int
    evidence: dict[str, Any] = field(default_factory=dict)
    # Set when part of the scope could not be checked: a binding with no matching findings then reports this
    # status instead of PASS (e.g. one lockfile audited, another unreadable or offline).
    incomplete: CheckStatus | None = None


def _not_run(msg: str) -> RawRun:
    return RawRun(CheckStatus.NOT_RUN, None, msg, 0, [], 0)


def _prepare(cfg: HarnessConfig, name: str, root: Path | None = None) -> tuple[str | None, str | None, RawRun | None]:
    spec = next(s for s in CATALOG.values() if s.tool == name)
    path, note = locate_tool(cfg, name, root)
    if path is None:
        return None, None, _not_run(note or f"{name} not installed (run `harness doctor`)")
    version = tool_version(path, name)
    if version is None:
        return None, None, RawRun(CheckStatus.CHECK_ERROR, None, f"could not determine {name} version", 0, [], 0)
    if spec.min_tool_version and _version_tuple(version) < _version_tuple(spec.min_tool_version):
        return None, None, RawRun(CheckStatus.CHECK_ERROR, version,
                                  f"{name} {version} is older than required {spec.min_tool_version}", 0, [], 0)
    return path, version, None


def run_gitleaks(cfg: HarnessConfig, scope: Scope) -> RawRun:
    if not scope.files:
        return RawRun(CheckStatus.NO_TARGETS, None, "no files in scope", 0, [], 0)
    path, version, early = _prepare(cfg, "gitleaks", scope.root)
    if early:
        return early
    stage = Stage(scope, scope.files)
    report = stage.dir.parent / f"{stage.dir.name}-gitleaks.json"
    try:
        no_ignores = stage.dir.parent / f"{stage.dir.name}-noignore"  # an empty folder: no .gitleaksignore
        no_ignores.mkdir(exist_ok=True)
        p = run([path, "dir", str(stage.dir), "--report-format", "json", "--report-path", str(report), "--redact",
                 "--no-banner", "--exit-code", "0", "--log-level", "error", "--ignore-gitleaks-allow",
                 "--gitleaks-ignore-path", str(no_ignores), "--max-target-megabytes",
                 str(max(1, -(-cfg.scan.max_file_bytes // 1_000_000)))], stage.dir, cfg.scan.timeout_seconds)
        if p.error or p.returncode != 0 or not report.exists():
            return RawRun(CheckStatus.CHECK_ERROR, version, p.error or f"gitleaks exited {p.returncode}: "
                          f"{p.stderr.strip()[:200]}", p.duration_ms, [], len(scope.files))
        data = json.loads(report.read_text(encoding="utf-8") or "[]")
        findings = [Finding("gitleaks.secrets", str(item.get("RuleID", "secret")),
                            f"{item.get('Description', 'Potential secret')} (value redacted)",
                            path=stage.rel(item.get("File", "")), line=item.get("StartLine"), tool_severity="high",
                            confidence="pattern_match")
                    for item in data]
        status = CheckStatus.FAIL if findings else CheckStatus.PASS
        return RawRun(status, version, f"{len(findings)} potential secret(s)", p.duration_ms, findings,
                      len(scope.files))
    except (json.JSONDecodeError, OSError) as exc:
        return RawRun(CheckStatus.CHECK_ERROR, version, f"unparsable gitleaks report: {exc}", 0, [], len(scope.files))
    finally:
        report.unlink(missing_ok=True)
        shutil.rmtree(stage.dir.parent / f"{stage.dir.name}-noignore", ignore_errors=True)
        stage.close()


def run_semgrep(cfg: HarnessConfig, scope: Scope, ruleset: str) -> RawRun:
    exts = PY_EXT if "python" in ruleset else JS_EXT
    targets = scope.matching(exts)
    if not targets:
        return RawRun(CheckStatus.NO_TARGETS, None, f"no {'Python' if exts == PY_EXT else 'JS/TS'} files in scope",
                      0, [], 0)
    rules_file = RULESET_DIR / f"{ruleset}.yaml"
    if not rules_file.is_file():
        return RawRun(CheckStatus.CHECK_ERROR, None, f"bundled ruleset {ruleset} missing", 0, [], 0)
    path, version, early = _prepare(cfg, "semgrep", scope.root)
    if early:
        return early
    stage = Stage(scope, targets)
    # An empty ignore file: otherwise semgrep's built-in list silently skips tests/, vendor/ and similar folders.
    (stage.dir / ".semgrepignore").write_text("", encoding="utf-8")
    try:
        p = run([path, "scan", "--config", str(rules_file), "--json", "--metrics", "off", "--disable-version-check",
                 "--quiet", "--no-git-ignore", "--disable-nosem", "--timeout", "60",
                 "--max-target-bytes", str(cfg.scan.max_file_bytes), str(stage.dir)], stage.dir,
                cfg.scan.timeout_seconds)
        if p.error or p.returncode not in (0, 1):
            return RawRun(CheckStatus.CHECK_ERROR, version, p.error or f"semgrep exited {p.returncode}: "
                          f"{p.stderr.strip()[-300:]}", p.duration_ms, [], len(targets))
        data = json.loads(p.stdout)
        # error-level problems, and per-file timeouts (the file was not fully checked), make the check unreliable
        fatal = [e for e in data.get("errors", []) if e.get("level") == "error"
                 or "timeout" in str(e.get("type", "")).lower()]
        if fatal:
            return RawRun(CheckStatus.CHECK_ERROR, version, f"semgrep errors: {fatal[0].get('message', '')[:200]}",
                          p.duration_ms, [], len(targets))
        findings = []
        for r in data.get("results", []):
            check_id = r.get("check_id", "")
            # semgrep prefixes ids with the config file's folders; an install path with a `uesh` folder in it
            # must not confuse this, so take the last occurrence
            short = check_id[check_id.rfind("uesh."):] if "uesh." in check_id else check_id
            findings.append(Finding("semgrep.local", short, r.get("extra", {}).get("message", "")[:500],
                                    path=stage.rel(r.get("path", "")), line=r.get("start", {}).get("line"),
                                    tool_severity=r.get("extra", {}).get("severity", "").lower(),
                                    confidence="pattern_match"))
        return RawRun(CheckStatus.FAIL if findings else CheckStatus.PASS, version, f"{len(findings)} result(s)",
                      p.duration_ms, findings, len(targets),
                      {"ruleset_sha256": sha256_bytes(rules_file.read_bytes())})
    except json.JSONDecodeError:
        return RawRun(CheckStatus.CHECK_ERROR, version, "unparsable semgrep output", 0, [], len(targets))
    finally:
        stage.close()


SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}


def run_bandit(cfg: HarnessConfig, scope: Scope) -> RawRun:
    targets = scope.matching(PY_EXT)
    if not targets:
        return RawRun(CheckStatus.NO_TARGETS, None, "no Python files in scope", 0, [], 0)
    path, version, early = _prepare(cfg, "bandit", scope.root)
    if early:
        return early
    stage = Stage(scope, targets)
    try:
        p = run([path, "-r", str(stage.dir), "-f", "json", "-q", "--exit-zero", "--ignore-nosec"], stage.dir, cfg.scan.timeout_seconds)
        if p.error or p.returncode != 0:
            return RawRun(CheckStatus.CHECK_ERROR, version, p.error or f"bandit exited {p.returncode}",
                          p.duration_ms, [], len(targets))
        data = json.loads(p.stdout)
        if data.get("errors"):
            return RawRun(CheckStatus.CHECK_ERROR, version, f"bandit could not parse {len(data['errors'])} file(s)",
                          p.duration_ms, [], len(targets))
        findings = [Finding("bandit.python", r.get("test_id", ""), r.get("issue_text", "")[:500],
                            path=stage.rel(r.get("filename", "")), line=r.get("line_number"),
                            tool_severity=r.get("issue_severity", "").lower(), confidence="pattern_match")
                    for r in data.get("results", [])]
        return RawRun(CheckStatus.FAIL if findings else CheckStatus.PASS, version, f"{len(findings)} issue(s)",
                      p.duration_ms, findings, len(targets))
    except json.JSONDecodeError:
        return RawRun(CheckStatus.CHECK_ERROR, version, "unparsable bandit output", 0, [], len(targets))
    finally:
        stage.close()


def run_pytest_suite(cfg: HarnessConfig, root: Path, suite_id: str, evidence_dir: Path) -> RawRun:
    suite = cfg.test_suites.get(suite_id)
    if suite is None:
        return _not_run(f"test suite '{suite_id}' is not declared in harness.yaml test_suites")
    python = cfg.tools.get("python") or sys.executable
    missing = [p for p in suite.paths if not (root / p).exists()]
    if missing:
        return RawRun(CheckStatus.CHECK_ERROR, None, f"suite paths missing: {', '.join(missing)}", 0, [], 0)
    p = run([python, "-m", "pytest", "-o", "addopts=", "-q", "-p", "no:cacheprovider", "--no-header", "-rf", "--",
             *suite.paths], root, suite.timeout_seconds)
    version_proc = run([python, "-m", "pytest", "--version"], root, 60)
    m = re.search(r"(\d+\.\d+(\.\d+)?)", version_proc.stdout + version_proc.stderr)
    version = m.group(1) if m else None
    log_path = evidence_dir / f"pytest-{suite_id}.log"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    log_path.write_text((p.stdout + p.stderr)[-200_000:], encoding="utf-8")
    if p.error:
        return RawRun(CheckStatus.CHECK_ERROR, version, p.error, p.duration_ms, [], 0)
    summary = (p.stdout.strip().splitlines() or [""])[-1][:200]
    if p.returncode == 0:
        if not re.search(r"\b[1-9]\d* passed", summary):  # every test skipped or deselected proves nothing
            return RawRun(CheckStatus.CHECK_ERROR, version, f"no test passed: {summary}", p.duration_ms, [], 0,
                          {"log": str(log_path)})
        return RawRun(CheckStatus.PASS, version, summary, p.duration_ms, [], 0, {"log": str(log_path)})
    if p.returncode == 1:
        failed = re.findall(r"^FAILED (\S+)", p.stdout, re.M)
        findings = [Finding("pytest.suite", "test-failed", f"test failed: {t}",
                            path=t.split("::")[0], confidence="confirmed_by_test") for t in failed[:50]]
        if not findings:
            findings = [Finding("pytest.suite", "test-failed", summary or "tests failed", confidence="confirmed_by_test")]
        return RawRun(CheckStatus.FAIL, version, summary, p.duration_ms, findings, 0, {"log": str(log_path)})
    if p.returncode == 5:
        return RawRun(CheckStatus.CHECK_ERROR, version, "no tests were collected", p.duration_ms, [], 0)
    return RawRun(CheckStatus.CHECK_ERROR, version, f"pytest exited {p.returncode}: {summary}", p.duration_ms, [], 0)


# --------------------------------------------------------------------------- dependency audits

PY_TRIGGERS = ("pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "Pipfile.lock", "poetry.lock", "uv.lock",
               "pdm.lock", "pylock.toml")
PY_UNREADABLE_LOCKS = ("poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock", "pylock.toml")
REQUIREMENTS_RE = re.compile(r"^requirements[^/]*\.txt$", re.I)
NPM_LOCKS = ("npm-shrinkwrap.json", "package-lock.json")
NPM_UNREADABLE_LOCKS = ("yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
NPM_RANK = {"info": 0, "low": 1, "moderate": 2, "high": 3, "critical": 4}
OFFLINE_HINTS = ("ConnectionError", "Max retries", "NameResolution", "getaddrinfo", "ENOTFOUND", "ECONNREFUSED",
                 "EAI_AGAIN", "ETIMEDOUT", "ECONNRESET", "timed out", "Temporary failure in name resolution")


def _base(rel: str) -> str:
    return rel.rsplit("/", 1)[-1]


def _dir(rel: str) -> str:
    return rel.rsplit("/", 1)[0] if "/" in rel else ""


def _join(d: str, name: str) -> str:
    return f"{d}/{name}" if d else name


def _offline(text: str) -> bool:
    return any(h in text for h in OFFLINE_HINTS)


def _tool_error(text: str, tool: str) -> str:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("WARNING")]
    last = scrub_secrets(lines[-1] if lines else "no output")[:240]
    hint = "could not reach the advisory service (offline or blocked?): " if _offline(text) else ""
    return f"{tool}: {hint}{last}"


def _pyproject_has_dependencies(path: Path) -> bool:
    import tomllib

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return True  # unreadable: cannot show there is nothing to audit
    project = data.get("project", {})
    poetry = {k: v for k, v in data.get("tool", {}).get("poetry", {}).get("dependencies", {}).items() if k != "python"}
    return bool(project.get("dependencies") or project.get("optional-dependencies") or poetry)


def _manifest_dirs(scope: Scope, triggers: tuple[str, ...], requirements: bool = False) -> list[str]:
    dirs = set()
    for f in scope.files:
        if "node_modules/" in f or f.startswith("node_modules"):
            continue
        if _base(f) in triggers or (requirements and REQUIREMENTS_RE.match(_base(f))):
            dirs.add(_dir(f))
    return sorted(dirs)


def run_pip_audit(cfg: HarnessConfig, scope: Scope) -> RawRun:
    """Audit pinned requirements files next to any Python manifest in scope. Never installs anything."""
    dirs = _manifest_dirs(scope, PY_TRIGGERS, requirements=True)
    if not dirs:
        return RawRun(CheckStatus.NO_TARGETS, None, "no Python dependency manifests in scope", 0, [], 0)
    audits: dict[str, list[str]] = {}
    unaudited: list[str] = []
    for d in dirs:
        folder = scope.root / d if d else scope.root
        reqs = sorted(_join(d, p.name) for p in folder.glob("requirements*.txt")
                      if p.is_file() and not p.is_symlink() and REQUIREMENTS_RE.match(p.name))
        if reqs:
            audits[d] = reqs
            continue
        locks = [n for n in PY_UNREADABLE_LOCKS if (folder / n).is_file()]
        if locks:
            unaudited.append(f"{_join(d, locks[0])} (pip-audit reads pinned requirements files; export one, e.g. "
                             f"`uv export` or `poetry export`)")
        elif (folder / "pyproject.toml").is_file() and _pyproject_has_dependencies(folder / "pyproject.toml"):
            unaudited.append(f"{_join(d, 'pyproject.toml')} (dependencies are not pinned: commit a lock or a pinned "
                             f"requirements file)")
        elif any((folder / n).is_file() for n in ("setup.py", "setup.cfg", "Pipfile")):
            unaudited.append(f"{d or '.'} (setup.py/setup.cfg/Pipfile dependencies cannot be audited without a "
                             f"pinned requirements file)")
    if not audits and not unaudited:
        return RawRun(CheckStatus.NO_TARGETS, None, "no Python dependencies to audit", 0, [], 0)
    if not audits:
        return RawRun(CheckStatus.NOT_RUN, None, "not audited: " + "; ".join(unaudited), 0, [], 0)
    path, version, early = _prepare(cfg, "pip-audit", scope.root)
    if early:
        return early
    findings: list[Finding] = []
    errors: list[str] = []
    skipped: list[str] = []
    files = [f for reqs in audits.values() for f in reqs]
    stage = Stage(scope, [])
    start = time.monotonic()
    try:
        for d, reqs in audits.items():
            for rel in reqs:  # copy every requirements file of the folder, so `-r other.txt` includes resolve
                dest = stage.dir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(scope.root / rel, dest)
        for rel in files:
            p = run([path, "-r", Path(rel).name, "--disable-pip", "--no-deps", "--format", "json",
                     "--progress-spinner", "off", "--timeout", "30"],
                    (stage.dir / _dir(rel)) if _dir(rel) else stage.dir, cfg.scan.timeout_seconds)
            try:
                data = json.loads(p.stdout) if p.stdout.strip() else None
            except json.JSONDecodeError:
                data = None
            if p.error or not isinstance(data, dict) or "dependencies" not in data:
                errors.append(f"{rel}: {p.error or _tool_error(p.stderr, 'pip-audit')}")
                continue
            seen = set()
            for dep in data["dependencies"]:
                if dep.get("skip_reason"):
                    skipped.append(f"{rel}: {dep.get('name')} ({str(dep['skip_reason'])[:80]})")
                for v in dep.get("vulns") or []:
                    key = (dep.get("name"), v.get("id"))
                    if key in seen:
                        continue
                    seen.add(key)
                    aliases = [a for a in v.get("aliases") or [] if a != v.get("id")][:3]
                    fixes = ", ".join(v.get("fix_versions") or []) or "no fixed release yet"
                    findings.append(Finding(
                        "pip-audit.python", str(v.get("id", "vulnerability")),
                        f"{dep.get('name')} {dep.get('version')}: {v.get('id')}"
                        + (f" ({', '.join(aliases)})" if aliases else "") + f"; fixed in {fixes}",
                        path=rel, tool_severity="unknown", confidence="advisory_database"))
    finally:
        stage.close()
    problems = errors + [f"skipped {s}" for s in skipped] + [f"not audited: {u}" for u in unaudited]
    message = f"{len(findings)} known vulnerabilit{'y' if len(findings) == 1 else 'ies'} in {len(files)} file(s)"
    if problems:
        message += "; " + "; ".join(problems)[:600]
    duration = int((time.monotonic() - start) * 1000)
    incomplete = CheckStatus.CHECK_ERROR if (errors or skipped) else (CheckStatus.NOT_RUN if unaudited else None)
    if findings:
        return RawRun(CheckStatus.FAIL, version, message, duration, findings, len(files), incomplete=incomplete)
    if incomplete:
        return RawRun(incomplete, version, message, duration, [], len(files))
    return RawRun(CheckStatus.PASS, version, message, duration, [], len(files))


def _package_has_dependencies(path: Path) -> bool:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return True
    return any(data.get(k) for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"))


def run_npm_audit(cfg: HarnessConfig, scope: Scope, omit_dev: bool = False) -> RawRun:
    """`npm audit --package-lock-only` per package folder in scope: no install, no scripts, no project .npmrc."""
    dirs = _manifest_dirs(scope, ("package.json", *NPM_LOCKS, *NPM_UNREADABLE_LOCKS))
    if not dirs:
        return RawRun(CheckStatus.NO_TARGETS, None, "no Node dependency manifests in scope", 0, [], 0)
    audits: dict[str, str] = {}
    unaudited: list[str] = []
    findings: list[Finding] = []
    for d in dirs:
        folder = scope.root / d if d else scope.root
        lock = next((n for n in NPM_LOCKS if (folder / n).is_file() and not (folder / n).is_symlink()), None)
        other = next((n for n in NPM_UNREADABLE_LOCKS if (folder / n).is_file()), None)
        if lock:
            audits[d] = lock
        elif other:
            unaudited.append(f"{_join(d, other)} (npm audit reads package-lock.json / npm-shrinkwrap.json only)")
        elif (folder / "package.json").is_file() and _package_has_dependencies(folder / "package.json"):
            findings.append(Finding("npm-audit.node", "missing-lockfile",
                                    "package.json declares dependencies but no lockfile is committed "
                                    "(SEC-DEP-001: commit package-lock.json)",
                                    path=_join(d, "package.json"), tool_severity="moderate",
                                    confidence="deterministic"))
    if not audits:
        if findings:
            return RawRun(CheckStatus.FAIL, None, f"{len(findings)} package folder(s) without a lockfile", 0,
                          findings, 0, incomplete=CheckStatus.NOT_RUN if unaudited else None)
        if unaudited:
            return RawRun(CheckStatus.NOT_RUN, None, "not audited: " + "; ".join(unaudited), 0, [], 0)
        return RawRun(CheckStatus.NO_TARGETS, None, "no Node dependencies to audit", 0, [], 0)
    path, version, early = _prepare(cfg, "npm", scope.root)
    if early:
        if findings:  # the missing-lockfile findings need no tool; keep them, but the audit itself did not run
            return RawRun(CheckStatus.FAIL, None, early.message, 0, findings, 0, incomplete=early.status)
        return early
    errors: list[str] = []
    stage = Stage(scope, [])
    start = time.monotonic()
    try:
        for d, lock in audits.items():
            work = stage.dir / d if d else stage.dir
            work.mkdir(parents=True, exist_ok=True)
            for name in ("package.json", lock):  # only these two files: never .npmrc, scripts or node_modules
                src = (scope.root / d / name) if d else (scope.root / name)
                if src.is_file() and not src.is_symlink():
                    shutil.copyfile(src, work / name)
            argv = [path, "audit", "--json", "--package-lock-only", *(["--omit=dev"] if omit_dev else [])]
            p = run(argv, work, cfg.scan.timeout_seconds)
            rel = _join(d, lock)
            try:
                data = json.loads(p.stdout) if p.stdout.strip() else None
            except json.JSONDecodeError:
                data = None
            if p.error or not isinstance(data, dict):
                errors.append(f"{rel}: {p.error or _tool_error(p.stderr or p.stdout, 'npm audit')}")
                continue
            if "error" in data:
                err = data["error"] if isinstance(data["error"], dict) else {"summary": str(data["error"])}
                text = f"{err.get('code', '')} {err.get('summary', '')}".strip() or "unknown error"
                detail = str(err.get("detail") or "")
                hint = "could not reach the registry (offline or blocked?): " if _offline(text + detail) else ""
                errors.append(f"{rel}: npm audit: {hint}{scrub_secrets(text)[:240]}")
                continue
            if "vulnerabilities" not in data:
                errors.append(f"{rel}: unrecognised npm audit report (auditReportVersion "
                              f"{data.get('auditReportVersion')})")
                continue
            seen = set()
            for name, vuln in (data.get("vulnerabilities") or {}).items():
                advisories = [v for v in vuln.get("via") or [] if isinstance(v, dict)]
                fix = vuln.get("fixAvailable")
                fix_text = ("fix available" + (f": {fix.get('name')} {fix.get('version')}" if isinstance(fix, dict)
                                               else "")) if fix else "no fix available"
                if not advisories:  # affected only through another vulnerable package
                    via = ", ".join(str(v) for v in vuln.get("via") or [])[:120]
                    key = (name, "via:" + via)
                    if key not in seen:
                        seen.add(key)
                        findings.append(Finding("npm-audit.node", f"via:{via}"[:100],
                                                f"{name} is vulnerable through {via}; {fix_text}", path=rel,
                                                tool_severity=str(vuln.get("severity", "")).lower(),
                                                confidence="advisory_database"))
                    continue
                for adv in advisories:
                    url = str(adv.get("url") or "")
                    adv_id = url.rstrip("/").rsplit("/", 1)[-1] if url else str(adv.get("source", "advisory"))
                    if (name, adv_id) in seen:
                        continue
                    seen.add((name, adv_id))
                    findings.append(Finding(
                        "npm-audit.node", adv_id[:100],
                        f"{name} {adv.get('range', '')}: {str(adv.get('title', ''))[:200]}; {fix_text}".strip(),
                        path=rel, tool_severity=str(adv.get("severity") or vuln.get("severity") or "").lower(),
                        confidence="advisory_database"))
    finally:
        stage.close()
    problems = errors + [f"not audited: {u}" for u in unaudited]
    message = f"{len(findings)} finding(s) in {len(audits)} lockfile(s)"
    if problems:
        message += "; " + "; ".join(problems)[:600]
    duration = int((time.monotonic() - start) * 1000)
    incomplete = CheckStatus.CHECK_ERROR if errors else (CheckStatus.NOT_RUN if unaudited else None)
    if findings:
        return RawRun(CheckStatus.FAIL, version, message, duration, findings, len(audits), incomplete=incomplete)
    if incomplete:
        return RawRun(incomplete, version, message, duration, [], len(audits))
    return RawRun(CheckStatus.PASS, version, message, duration, [], len(audits))


# --------------------------------------------------------------------------- orchestration


def execute_checks(cfg: HarnessConfig, root: Path, scope: Scope, bindings: list[CheckBinding],
                   evidence_dir: Path) -> tuple[dict[str, CheckResult], dict[str, RawRun]]:
    """Run each distinct tool execution once, then derive per-binding results by filtering."""
    raw: dict[str, RawRun] = {}
    results: dict[str, CheckResult] = {}
    for b in bindings:
        key = check_key(b.validator, b.config)
        if key in results or b.validator == "manual.review":
            continue
        if b.validator == "gitleaks.secrets":
            run_key = "gitleaks"
            if run_key not in raw:
                raw[run_key] = run_gitleaks(cfg, scope)
            base = raw[run_key]
            findings = base.findings
        elif b.validator == "semgrep.local":
            run_key = f"semgrep:{b.config['ruleset']}"
            if run_key not in raw:
                raw[run_key] = run_semgrep(cfg, scope, b.config["ruleset"])
            base = raw[run_key]
            wanted = set(b.config.get("rule_ids") or [])
            findings = [f for f in base.findings if not wanted or f.tool_rule_id in wanted]
        elif b.validator == "bandit.python":
            run_key = "bandit"
            if run_key not in raw:
                raw[run_key] = run_bandit(cfg, scope)
            base = raw[run_key]
            tests = set(b.config.get("tests") or [])
            floor = SEVERITY_RANK[b.config.get("min_severity", "low")]
            findings = [f for f in base.findings if (not tests or f.tool_rule_id in tests)
                        and SEVERITY_RANK.get(f.tool_severity, 0) >= floor]
        elif b.validator == "pip-audit.python":
            run_key = "pip-audit"
            if run_key not in raw:
                raw[run_key] = run_pip_audit(cfg, scope)
            base = raw[run_key]
            findings = base.findings
        elif b.validator == "npm-audit.node":
            omit_dev = bool(b.config.get("omit_dev"))
            run_key = f"npm-audit:{'prod' if omit_dev else 'all'}"
            if run_key not in raw:
                raw[run_key] = run_npm_audit(cfg, scope, omit_dev)
            base = raw[run_key]
            floor = NPM_RANK[b.config.get("min_severity", "low")]
            findings = [f for f in base.findings if f.tool_rule_id == "missing-lockfile"
                        or NPM_RANK.get(f.tool_severity, NPM_RANK["critical"]) >= floor]
        elif b.validator == "pytest.suite":
            run_key = f"pytest:{b.config['suite_id']}"
            if run_key not in raw:
                raw[run_key] = run_pytest_suite(cfg, root, b.config["suite_id"], evidence_dir)
            base = raw[run_key]
            findings = base.findings
        else:
            continue
        status = base.status
        message = base.message
        if status in (CheckStatus.PASS, CheckStatus.FAIL):
            # part of the scope unchecked: no matching finding is not a PASS
            status = CheckStatus.FAIL if findings else (base.incomplete or CheckStatus.PASS)
            if b.validator != "pytest.suite":  # report this binding's own count, not the whole tool run's
                message = f"{len(findings)} matching finding(s) ({len(base.findings)} in the tool run)"
                if base.incomplete:
                    message += f"; {base.message}"[:700]
        results[key] = CheckResult(b.validator, status, base.version, message, base.duration_ms, findings,
                                   base.files_scanned)
    return results, raw

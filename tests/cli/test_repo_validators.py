"""Built-in repository validators: sensitive files, .gitignore coverage, compose ports and git-history secrets."""

from __future__ import annotations

import secrets
import shutil
import subprocess
from pathlib import Path

import pytest

from uesh_cli import runners
from uesh_cli.config import load_config
from uesh_cli.runners import (build_scope, compose_findings, execute_checks, parse_port, run_compose_ports,
                              run_gitleaks_history, run_sensitive_files, sensitive_kind)
from uesh_core.gate import CheckStatus
from uesh_core.schema import CheckBinding
from uesh_core.validators_catalog import validate_binding_config

CONFIG = "project: {key: demo}\npolicy: {source: ./registry, trusted_keys: [AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=]}\n"
HAS_GIT = shutil.which("git") is not None
# assembled at runtime so secret scanners do not mistake the test data for a real key
PEM_KEY = b"-----BEGIN " + b"PRIVATE KEY-----\n"
PEM_RSA_KEY = b"-----BEGIN RSA " + b"PRIVATE KEY-----"


def _project(tmp_path: Path, files: dict[str, bytes | str], git: bool = True) -> Path:
    (tmp_path / "harness.yaml").write_text(CONFIG, encoding="utf-8")
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content if isinstance(content, bytes) else content.encode())
    if git:
        _git(tmp_path, "init", "-q")
    return tmp_path


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                    *args], cwd=root, check=True, capture_output=True)


def _scope(root: Path, mode: str = "full"):
    files = [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]
    return build_scope(root, load_config(root), files, mode)


# --------------------------------------------------------------------------- classification


@pytest.mark.parametrize("rel, head, expected", [
    (".env", b"DB_PASSWORD=x", "env"),
    ("api/.env.production", b"", "env"),
    ("var/compose.env", b"", "env"),
    (".env.example", b"DB_PASSWORD=", None),
    (".env.local.sample", b"", None),
    ("example.env", b"", None),
    (".envrc", b"", None),
    ("certs/server.key", PEM_KEY, "private-key"),
    ("certs/ca.pem", b"-----BEGIN CERTIFICATE-----\n", None),
    ("certs/bundle.pem", b"-----BEGIN CERTIFICATE-----\n...\n" + PEM_RSA_KEY, "private-key"),
    ("deploy/id_ed25519", b"", "private-key"),
    ("deploy/id_ed25519.pub", b"ssh-ed25519 AAAA", None),
    ("keys/release.p12", b"\x30\x82", "private-key"),
    ("data/app.db", b"SQLite format 3\x00rest", "database"),
    ("Thumbs.db", b"\xd0\xcf\x11\xe0", None),
    ("data/cache.bin", b"SQLite format 3\x00", "database"),
    ("backups/prod.dump", b"", "database"),
    ("backups/prod.custom", b"PGDMP\x01", "database"),
    ("backups/2024-01.sql.gz", b"\x1f\x8b", "database"),
    ("db/dump.sql", b"CREATE TABLE x();", "database"),
    ("db/full.sql", b"--\n-- PostgreSQL database dump\n--", "database"),
    ("db/migrations/0001_init.sql", b"CREATE TABLE orders (id int);", None),
    ("exports/customers.xlsx", b"PK\x03\x04", "spreadsheet"),
    ("src/app.py", b"print('hi')", None),
])
def test_sensitive_kind(rel, head, expected):
    hit = sensitive_kind(rel, head)
    assert (hit[0] if hit else None) == expected


@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_sensitive_files_flags_committable_files_and_respects_categories(tmp_path):
    root = _project(tmp_path, {".env": "SECRET=1\n", ".env.example": "SECRET=\n", "report.xlsx": b"PK\x03\x04",
                               "app.py": "x = 1\n"})
    raw = run_sensitive_files(load_config(root), _scope(root), ["env", "spreadsheet"], [])
    assert raw.status == CheckStatus.FAIL
    assert sorted((f.tool_rule_id, f.path) for f in raw.findings) == [("env", ".env"), ("spreadsheet", "report.xlsx")]
    only_keys = run_sensitive_files(load_config(root), _scope(root), ["private-key"], [])
    assert only_keys.status == CheckStatus.PASS


def test_sensitive_files_checks_names_of_oversized_files(tmp_path):
    root = _project(tmp_path, {"harness.yaml": CONFIG + "scan: {max_file_bytes: 1024}\n",
                               "dump/prod.dump": b"x" * 4096}, git=False)
    scope = _scope(root)
    assert "dump/prod.dump" in scope.oversized and "dump/prod.dump" not in scope.files
    raw = run_sensitive_files(load_config(root), scope, ["database"], [])
    assert [f.path for f in raw.findings] == ["dump/prod.dump"]


@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_gitignore_coverage(tmp_path):
    root = _project(tmp_path, {".gitignore": ".env\n*.sql\n!keep.sql\n", "app.py": "x = 1\n"})
    raw = run_sensitive_files(load_config(root), _scope(root), [], [".env", "*.sql", "*.xlsx", "*.db"])
    assert raw.status == CheckStatus.FAIL
    assert sorted(f.message.split(" does not ignore ")[1].split(":")[0] for f in raw.findings) == ["*.db", "*.xlsx"]
    assert all(f.path == ".gitignore" and f.tool_rule_id == "gitignore-missing" for f in raw.findings)
    (root / ".gitignore").write_text(".env\n*.sql\n*.xlsx\n*.db\n", encoding="utf-8")
    ok = run_sensitive_files(load_config(root), _scope(root), [], [".env", "*.sql", "*.xlsx", "*.db"])
    assert ok.status == CheckStatus.PASS and "4/4" in ok.message


def test_gitignore_coverage_outside_git_is_not_run(tmp_path):
    root = _project(tmp_path, {"app.py": "x = 1\n"}, git=False)
    raw = run_sensitive_files(load_config(root), _scope(root), [], [".env"])
    assert raw.status == CheckStatus.NOT_RUN and "not a git repository" in raw.message
    # tracked-file findings still report, and the missing .gitignore check keeps the binding from passing
    (root / ".env").write_text("A=1\n", encoding="utf-8")
    mixed = run_sensitive_files(load_config(root), _scope(root), ["env"], [".env"])
    assert mixed.status == CheckStatus.FAIL and mixed.incomplete == CheckStatus.NOT_RUN


def test_sensitive_files_config_validation():
    assert validate_binding_config("repo.sensitive-files", {"categories": [], "gitignore": []})[1]
    assert validate_binding_config("repo.sensitive-files", {"gitignore": ["*.exe"]})[1]
    cfg, errors = validate_binding_config("repo.sensitive-files", {})
    assert not errors and cfg == {"categories": ["env", "private-key", "database", "spreadsheet"], "gitignore": []}
    assert validate_binding_config("compose.ports", {"extra_internal_ports": [0]})[1]
    assert validate_binding_config("compose.ports", {"command": "rm -rf /"})[1]
    assert validate_binding_config("gitleaks.history", {"max_commits": 0})[1]


# --------------------------------------------------------------------------- compose ports


@pytest.mark.parametrize("entry, expected", [
    ("5432:5432", (None, "5432")),
    ("127.0.0.1:5432:5432", ("127.0.0.1", "5432")),
    ("[::1]:6379:6379", ("::1", "6379")),
    ("${DB_PORT:-5432}:5432", (None, "5432")),
    ("${BIND:-127.0.0.1}:8080:80", ("127.0.0.1", "80")),
    ("5432", (None, "5432")),
    ("8000-8010:8000-8010/tcp", (None, "8000-8010/tcp")),
    ({"target": 5432, "published": 5432}, (None, "5432")),
    ({"target": 5432, "published": 5432, "host_ip": "127.0.0.1"}, ("127.0.0.1", "5432")),
])
def test_parse_port(entry, expected):
    assert parse_port(entry)[:2] == expected


COMPOSE = """
services:
  db:
    image: postgres:16
    ports:
      - "5432:5432"
  cache:
    image: redis:7
    ports: ["127.0.0.1:6379:6379"]
  api:
    build: .
    ports:
      - "8765:8000"
  gateway:
    image: example/whatsapp-gateway
    ports:
      - target: 3000
        published: 3000
  nginx:
    image: nginx:1.27
    ports: ["80:80", "443:443"]
"""


def test_compose_findings_internal_ports_and_proxy_bypass():
    found = compose_findings("docker-compose.yml", COMPOSE, runners.INTERNAL_PORTS, True)
    assert [(f.tool_rule_id, f.line) for f in found] == [
        ("internal-port-published", 6), ("proxy-bypass", 13), ("proxy-bypass", 17)]
    assert "PostgreSQL" in found[0].message
    without_bypass = compose_findings("docker-compose.yml", COMPOSE, runners.INTERNAL_PORTS, False)
    assert [f.tool_rule_id for f in without_bypass] == ["internal-port-published"]


def test_compose_without_proxy_only_flags_internal_ports():
    text = "services:\n  api:\n    ports: ['8000:8000']\n  mongo:\n    image: mongo\n    ports: ['27017']\n"
    found = compose_findings("compose.yaml", text, runners.INTERNAL_PORTS, True)
    assert [(f.tool_rule_id, f.line) for f in found] == [("internal-port-published", 6)]


def test_run_compose_ports_states(tmp_path):
    root = _project(tmp_path, {"app.py": "x = 1\n"}, git=False)
    assert run_compose_ports(load_config(root), _scope(root), [], True).status == CheckStatus.NO_TARGETS
    (root / "compose.yaml").write_text("services:\n  api:\n    image: x\n    ports: ['127.0.0.1:8000:8000']\n",
                                       encoding="utf-8")
    assert run_compose_ports(load_config(root), _scope(root), [], True).status == CheckStatus.PASS
    (root / "docker-compose.prod.yml").write_text("services: [unclosed\n", encoding="utf-8")
    broken = run_compose_ports(load_config(root), _scope(root), [], True)
    assert broken.status == CheckStatus.CHECK_ERROR and "docker-compose.prod.yml" in broken.message
    (root / "docker-compose.prod.yml").write_text("a: &x [*x]\nservices:\n  s:\n    ports: *x\n", encoding="utf-8")
    assert run_compose_ports(load_config(root), _scope(root), [], True).status in (CheckStatus.CHECK_ERROR,
                                                                                  CheckStatus.PASS)


def test_extra_internal_ports_binding(tmp_path):
    root = _project(tmp_path, {"compose.yaml": "services:\n  wa:\n    image: gw\n    ports: ['8765:8765']\n"},
                    git=False)
    cfg = load_config(root)
    binding = CheckBinding(validator="compose.ports", config={"extra_internal_ports": [8765], "proxy_bypass": True})
    results, _ = execute_checks(cfg, root, _scope(root), [binding], root / "evidence")
    (result,) = results.values()
    assert result.status == CheckStatus.FAIL and result.findings[0].tool_rule_id == "internal-port-published"


# --------------------------------------------------------------------------- git history


def _gitleaks_available(root: Path) -> bool:
    path, _ = runners.locate_tool(load_config(root), "gitleaks", root)
    return path is not None


@pytest.mark.skipif(not HAS_GIT, reason="git not installed")
def test_gitleaks_history_finds_removed_secret_and_ignores_project_suppressions(tmp_path):
    root = _project(tmp_path, {"app.py": "x = 1\n"})
    if not _gitleaks_available(root):
        pytest.skip("gitleaks not installed")
    token = "ghp_" + secrets.token_hex(18)
    (root / "app.py").write_text(f'TOKEN = "{token}"\n', encoding="utf-8")
    _git(root, "add", "."), _git(root, "commit", "-qm", "add token")
    (root / "app.py").write_text("TOKEN = None\n", encoding="utf-8")
    (root / ".gitleaksignore").write_text("*\n", encoding="utf-8")
    (root / ".gitleaks.toml").write_text('[allowlist]\npaths = [".*"]\n', encoding="utf-8")
    _git(root, "add", "."), _git(root, "commit", "-qm", "remove token")
    cfg = load_config(root)
    raw = run_gitleaks_history(cfg, _scope(root), 10000)
    assert raw.status == CheckStatus.FAIL, raw.message
    assert [(f.path, f.line) for f in raw.findings] == [("app.py", 1)]
    assert token not in raw.findings[0].message
    assert run_gitleaks_history(cfg, _scope(root, "changed (working tree)"), 10000).status == CheckStatus.NO_TARGETS


def test_gitleaks_history_outside_git(tmp_path):
    root = _project(tmp_path, {"app.py": "x = 1\n"}, git=False)
    raw = run_gitleaks_history(load_config(root), _scope(root), 10000)
    assert raw.status == CheckStatus.NO_TARGETS and "not a git repository" in raw.message

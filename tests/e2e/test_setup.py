"""`harness setup`: one command connects a fresh project to a real signed release and installs the agent files."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import yaml

from uesh_api import db as dbmod
from uesh_api.seed import load_seeds
from uesh_api.services.releases import process_pending

from ..api.helpers import ok
from .test_vertical_slice import SEED_COUNTS, _approve_everything, _submit_all, approve_packs_and_agents

REPO = Path(__file__).resolve().parents[2]


def _publish_release(login, settings) -> str:
    author, reviewer, releaser = login("author"), login("reviewer"), login("releaser")
    with dbmod.session_factory()() as s:
        load_seeds(s, [REPO / "seed" / "security", REPO / "seed" / "engineering"], "author@example.test")
        s.commit()
    _submit_all(author, "documents")
    _approve_everything(reviewer)
    _submit_all(author, "rules")
    _approve_everything(reviewer)
    approve_packs_and_agents(author, reviewer)
    cand = ok(releaser.post("/releases", json={"notes": "setup"}), 201)
    ok(reviewer.post(f"/releases/{cand['id']}/review", json={"decision": "approved",
                                                            "snapshot_hash": cand["snapshot_hash"]}))
    ok(releaser.post(f"/releases/{cand['id']}/publish", headers={"Idempotency-Key": "setup-publish-1"}), 202)
    assert process_pending(dbmod.session_factory(), settings) == 1
    return ok(releaser.get(f"/releases/{cand['id']}"))["release_key"]


def _setup(cwd: Path, home: Path, *args: str):
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "UESH_CONFIG_HOME": str(home),
           "PATH": os.environ.get("PATH", "")}
    return subprocess.run([sys.executable, "-m", "uesh_cli.main", "setup", *args], cwd=cwd, capture_output=True,
                          text=True, timeout=600, env=env)


def _project(root: Path) -> Path:
    root.mkdir(parents=True)
    (root / "pyproject.toml").write_text('[project]\nname = "shop"\nversion = "0"\ndependencies = ["fastapi", "psycopg"]\n')
    (root / "app.py").write_text("def hello():\n    return 'hi'\n")
    return root


def test_one_command_sets_up_a_project_and_remembers_the_connection(login, settings, tmp_path):
    release_key = _publish_release(login, settings)
    home = tmp_path / "user-config"

    shop = _project(tmp_path / "Shop API")
    r = _setup(shop, home)
    assert r.returncode == 4 and "--source <registry> --trusted-key" in r.stderr  # first run needs the connection
    assert not (shop / "harness.yaml").exists() and not (shop / ".git").exists()  # a failed run changes nothing

    r = _setup(shop, home, "--source", str(settings.registry_path), "--trusted-key", settings._public_key,
               "--adapter", "claude-code,codex")
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"verified {release_key}" in r.stdout and "ready." in r.stdout
    assert (shop / ".git").is_dir()  # `harness check` needs git; setup initialised it

    cfg = yaml.safe_load((shop / "harness.yaml").read_text())
    assert cfg["project"]["key"] == "shop-api"
    assert cfg["project"]["frameworks"] == ["fastapi"] and cfg["project"]["database"] == "postgresql"
    assert cfg["policy"]["release"] == release_key
    assert cfg["policy"]["agents"][0] == "security-agent" and len(cfg["policy"]["agents"]) == SEED_COUNTS["agents"]
    assert "security-baseline" not in cfg["policy"]["packs"] and "engineering-database" in cfg["policy"]["packs"]

    skill = (shop / ".claude" / "skills" / "uesh-policy" / "SKILL.md").read_text()
    assert skill.startswith("---\nname: uesh-policy\ndescription: ")
    assert "harness plan --agent security-agent" in skill and "`database-agent`: schemas, migrations" in skill
    assert "SEC-SECRET-001@1" in (shop / "CLAUDE.md").read_text()
    assert "SEC-SECRET-001@1" in (shop / "AGENTS.md").read_text()
    connection = yaml.safe_load((home / "connection.yaml").read_text())
    assert connection["trusted_keys"] == [settings._public_key]

    # running it again changes nothing
    r = _setup(shop, home)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "unchanged  CLAUDE.md" in r.stdout and "unchanged  .claude/skills/uesh-policy/SKILL.md" in r.stdout

    # and keeps the project's own choices; the rules that apply follow them
    cfg["project"]["multi_tenant"] = False
    (shop / "harness.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    r = _setup(shop, home)
    assert r.returncode == 0, r.stdout + r.stderr
    assert yaml.safe_load((shop / "harness.yaml").read_text())["project"]["multi_tenant"] is False
    assert "not enabled here" not in r.stdout

    # a project that narrowed its agents is told what the release offers, and keeps its choice
    cfg = yaml.safe_load((shop / "harness.yaml").read_text())
    cfg["policy"]["agents"] = ["security-agent"]
    (shop / "harness.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    r = _setup(shop, home, "--update")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "not enabled here: " in r.stdout and "system-design-agent" in r.stdout
    assert "to enable: harness setup --update --agents security-agent," in r.stdout
    assert yaml.safe_load((shop / "harness.yaml").read_text())["policy"]["agents"] == ["security-agent"]
    r = _setup(shop, home, "--update", "--agents", ",".join(a for a in cfg["policy"]["agents"]) + ",system-design-agent")
    assert r.returncode == 0, r.stdout + r.stderr
    assert yaml.safe_load((shop / "harness.yaml").read_text())["policy"]["agents"] == ["security-agent",
                                                                                     "system-design-agent"]

    # the next project needs no flags; a skill file someone else wrote is never overwritten without --force
    blog = _project(tmp_path / "blog")
    (blog / ".claude" / "skills" / "uesh-policy").mkdir(parents=True)
    (blog / ".claude" / "skills" / "uesh-policy" / "SKILL.md").write_text("my own skill\n")
    r = _setup(blog, home)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "refused" in r.stdout and "partly ready." in r.stdout
    assert (blog / ".claude" / "skills" / "uesh-policy" / "SKILL.md").read_text() == "my own skill\n"
    r = _setup(blog, home, "--force")
    assert r.returncode == 0 and "ready." in r.stdout and "partly" not in r.stdout
    assert "name: uesh-policy" in (blog / ".claude" / "skills" / "uesh-policy" / "SKILL.md").read_text()

    # and the project works straight away
    plan = subprocess.run([sys.executable, "-m", "uesh_cli.main", "plan", "--task", "Add an orders endpoint"],
                          cwd=shop, capture_output=True, text=True, timeout=300,
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    assert plan.returncode == 0, plan.stdout + plan.stderr
    assert "SEC-SECRET-001" in (shop / ".harness" / "context" / "plan.md").read_text()


def _harness(cwd: Path, home: Path, *args: str):
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "UESH_CONFIG_HOME": str(home)}
    return subprocess.run([sys.executable, "-m", "uesh_cli.main", *args], cwd=cwd, capture_output=True, text=True,
                          timeout=600, env=env)


def test_a_cloned_project_cannot_supply_its_own_local_state_registry_or_connection(login, settings, tmp_path):
    """Regression tests for the CLI security review: what a repository ships must not be trusted."""
    _publish_release(login, settings)
    home = tmp_path / "user-config"
    shop = _project(tmp_path / "shop")
    r = _setup(shop, home, "--source", str(settings.registry_path), "--trusted-key", settings._public_key,
               "--adapter", "codex")
    assert r.returncode == 0, r.stdout + r.stderr

    # 1. a registry mirror carrying extra git settings (fsmonitor runs a program) is thrown away and re-cloned
    mirror = shop / ".harness" / "cache" / "registry.git"
    subprocess.run(["git", "config", "--file", str(mirror / "config"), "core.fsmonitor", "planted-command"], check=True)
    r = _harness(shop, home, "sync")
    assert r.returncode == 0, f"{r.returncode} {r.stdout!r} {r.stderr!r}"
    planted = subprocess.run(["git", "config", "--file", str(mirror / "config"), "core.fsmonitor"],
                             capture_output=True, text=True)
    assert planted.stdout.strip() == ""

    # 2. a file too large to scan is not silently left out: the gate cannot say PASS
    subprocess.run(["git", "add", "-A"], cwd=shop, check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-qm", "init"],
                   cwd=shop, check=True)
    (shop / "big.py").write_text("x = 1\n" + "#" * 1_100_000 + "\n")
    r = _harness(shop, home, "check", "--all", "--format", "json")

    report = json.loads(r.stdout)
    assert report["scope"]["skipped"] and report["gate"] in ("INCOMPLETE", "BLOCKED"), report["gate"]
    (shop / "big.py").unlink()

    # 3. a repository that commits files inside .harness/ (attestations, guide index, mirror) is refused
    (shop / ".harness" / ".gitignore").unlink()
    subprocess.run(["git", "add", "-f", ".harness/session.db"], cwd=shop, check=True)
    r = _harness(shop, home, "check", "--all")
    assert r.returncode != 0 and "commits files inside .harness/" in (r.stdout + r.stderr)
    subprocess.run(["git", "rm", "-q", "--cached", "-r", ".harness"], cwd=shop, check=True)

    # 4. another project's harness.yaml does not become the remembered connection for new projects
    other = _project(tmp_path / "cloned")
    cfg = yaml.safe_load((shop / "harness.yaml").read_text())
    cfg["policy"]["source"] = str(tmp_path / "attacker-registry")
    cfg["policy"]["trusted_keys"] = [settings._public_key, "A" * 43 + "="]
    (other / "harness.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    _setup(other, home, "--trusted-key", settings._public_key)  # fails to sync (no such registry): fine
    connection = yaml.safe_load((home / "connection.yaml").read_text())
    assert connection["source"] == Path(settings.registry_path).resolve().as_posix()
    assert connection["trusted_keys"] == [settings._public_key]

    # 5. CI: a change that edits harness.yaml cannot pass, and the trust root can come from the environment
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.test"]
    subprocess.run(git + ["commit", "-qam", "base", "--allow-empty"], cwd=shop, check=True)
    subprocess.run(["git", "branch", "-f", "base-ref"], cwd=shop, check=True)
    cfg = yaml.safe_load((shop / "harness.yaml").read_text())
    cfg["scan"] = {"exclude": ["**"]}  # would hide every file from every scanner
    (shop / "harness.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    subprocess.run(git + ["commit", "-qam", "switch scanning off"], cwd=shop, check=True)
    env_keys = {**os.environ, "UESH_TRUSTED_KEYS": settings._public_key, "UESH_CONFIG_HOME": str(home)}
    r = subprocess.run([sys.executable, "-m", "uesh_cli.main", "check", "--base", "base-ref", "--format", "json",
                        "--ignore-attestations"], cwd=shop, capture_output=True, text=True, timeout=600, env=env_keys)
    report = json.loads(r.stdout)
    assert report["gate"] == "INCOMPLETE" and "edits harness.yaml" in report["gate_explanation"]
    r = subprocess.run([sys.executable, "-m", "uesh_cli.main", "check", "--base", "base-ref"], cwd=shop,
                       capture_output=True, text=True, timeout=600,
                       env={**env_keys, "UESH_TRUSTED_KEYS": "A" * 43 + "="})
    assert r.returncode == 4 and "verification" in (r.stdout + r.stderr).lower()  # an untrusted key: refused

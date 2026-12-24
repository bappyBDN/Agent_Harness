"""`harness setup`: one command connects a fresh project to a real signed release and installs the agent files."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import yaml

from uesh_api import db as dbmod
from uesh_api.seed import load_seeds
from uesh_api.services.releases import process_pending

from ..api.helpers import approve_pack, ok
from .test_vertical_slice import _approve_everything, _submit_all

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
    for key in ("security-baseline", "security-web-api", "security-saas", "security-ai", "engineering-backend-api",
                "engineering-oop", "engineering-database"):
        approve_pack(author, reviewer, key)
    for key in ("security-agent", "backend-api-agent", "oop-agent", "database-agent"):
        agent = ok(author.get(f"/agents/{key}"))["versions"][0]
        agent = ok(author.post(f"/agents/{key}/versions/1/submit", json={"revision": agent["revision"]}))
        ok(reviewer.post(f"/agents/{key}/versions/1/review",
                         json={"decision": "approved", "content_hash": agent["versions"][0]["content_hash"]}))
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
    assert cfg["policy"]["agents"][0] == "security-agent" and len(cfg["policy"]["agents"]) == 4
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

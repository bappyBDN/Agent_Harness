"""Unit tests for the CLI's handling of untrusted project content (December 2026 review)."""

import os
from pathlib import Path

import pytest

from uesh_cli import adapters
from uesh_cli.config import TRUSTED_KEYS_ENV, load_config

CONFIG = """project: {key: demo}
policy: {source: ./registry, trusted_keys: [AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=]}
"""


def test_release_keys_from_the_environment_replace_the_ones_in_harness_yaml(tmp_path, monkeypatch):
    (tmp_path / "harness.yaml").write_text(CONFIG)
    assert load_config(tmp_path).policy.trusted_keys == ["A" * 43 + "="]
    monkeypatch.setenv(TRUSTED_KEYS_ENV, "key-one, key-two")
    assert load_config(tmp_path).policy.trusted_keys == ["key-one", "key-two"]


def _symlink(target: Path, link: Path) -> None:
    try:
        os.symlink(target, link, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError):
        pytest.skip("this system does not allow creating symbolic links")


def test_agent_files_are_never_written_through_a_symlink(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("user's own file\n")
    project = tmp_path / "project"
    project.mkdir()
    _symlink(outside, project / "AGENTS.md")
    changes, _ = adapters.install(project, ["codex"], "policy body")
    assert [c.action for c in changes if c.path == "AGENTS.md"] == ["refused"]
    assert outside.read_text() == "user's own file\n"


def test_agent_folders_that_link_outside_the_project_are_refused(tmp_path):
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    project = tmp_path / "project"
    project.mkdir()
    _symlink(outside, project / ".claude")
    changes, _ = adapters.install(project, ["claude-code"], "policy body")
    assert all(c.action == "refused" for c in changes if c.path.startswith(".claude/"))
    assert not any(outside.iterdir())


def test_plain_paths_are_fine(tmp_path):
    assert adapters.unsafe_path(tmp_path, "AGENTS.md") is None
    assert adapters.unsafe_path(tmp_path, ".claude/skills/uesh-policy/SKILL.md") is None

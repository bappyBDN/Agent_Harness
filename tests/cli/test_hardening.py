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


def test_languages_found_in_the_repository_keep_language_rules_on(tmp_path):
    """A project set up before it had code (`languages: []`) must not keep SQL-injection rules switched off."""
    from uesh_cli.main import _project_facts

    (tmp_path / "harness.yaml").write_text(CONFIG.replace("{key: demo}", "{key: demo, languages: []}"))
    cfg = load_config(tmp_path)
    assert "languages" not in _project_facts(tmp_path, cfg)  # empty and nothing found: unknown, applied to be safe
    (tmp_path / "app.py").write_text("print('hi')\n")
    assert _project_facts(tmp_path, cfg)["languages"] == ["python"]
    (tmp_path / "harness.yaml").write_text(CONFIG.replace("{key: demo}", "{key: demo, languages: [go]}"))
    assert _project_facts(tmp_path, load_config(tmp_path))["languages"] == ["go", "python"]  # only ever grows


def test_scanners_are_found_in_the_tools_folder_but_never_in_the_project(tmp_path, monkeypatch):
    from uesh_cli import runners

    (tmp_path / "harness.yaml").write_text(CONFIG)
    cfg = load_config(tmp_path)
    exe = "gitleaks.exe" if os.name == "nt" else "gitleaks"
    tools = tmp_path / "tools"
    (tools / "bin").mkdir(parents=True)
    (tools / "bin" / exe).write_text("")
    monkeypatch.setattr(runners, "BUNDLED_TOOLS_DIR", tmp_path / "missing")
    monkeypatch.setattr(runners.shutil, "which", lambda name: None)
    monkeypatch.setenv(runners.TOOLS_DIR_ENV, str(tools))
    assert runners.resolve_tool(cfg, "gitleaks") == str(tools / "bin" / exe)
    monkeypatch.setenv(runners.TOOLS_DIR_ENV, "tools")  # relative: would resolve inside the project; ignored
    monkeypatch.chdir(tmp_path)
    assert runners.resolve_tool(cfg, "gitleaks") is None


def test_a_project_cannot_supply_its_own_scanner_through_harness_yaml(tmp_path, monkeypatch):
    """A pull request could add `tools: {gitleaks: ./fake}` that always reports clean."""
    from uesh_cli import runners

    project = tmp_path / "project"
    project.mkdir()
    fake = project / "bin" / "gitleaks"
    fake.parent.mkdir()
    fake.write_text("")
    outside = tmp_path / "runner-tools" / "gitleaks"
    outside.parent.mkdir()
    outside.write_text("")
    venv_python = project / ".venv" / "python"
    venv_python.parent.mkdir()
    venv_python.write_text("")

    def cfg_with(tools: str):
        (project / "harness.yaml").write_text(CONFIG + f"tools: {{{tools}}}\n")
        return load_config(project)

    path, note = runners.locate_tool(cfg_with("gitleaks: bin/gitleaks"), "gitleaks", project)
    assert path is None and "absolute path" in note
    path, note = runners.locate_tool(cfg_with(f"gitleaks: '{fake.as_posix()}'"), "gitleaks", project)
    assert path is None and "inside the project" in note
    assert runners.locate_tool(cfg_with(f"gitleaks: '{outside.as_posix()}'"), "gitleaks", project)[0] == str(outside)
    # the project's own virtualenv may run its own tests: that executes project code by definition
    assert runners.locate_tool(cfg_with(f"python: '{venv_python.as_posix()}'"), "python", project)[0] == \
        str(venv_python)
    # CI trust mode: harness.yaml belongs to the pull request, so its scanner paths are ignored entirely
    monkeypatch.setenv(TRUSTED_KEYS_ENV, "ci-key")
    monkeypatch.setattr(runners, "BUNDLED_TOOLS_DIR", tmp_path / "none")
    monkeypatch.delenv(runners.TOOLS_DIR_ENV, raising=False)
    monkeypatch.setattr(runners.shutil, "which", lambda name: None)
    assert runners.locate_tool(cfg_with(f"gitleaks: '{outside.as_posix()}'"), "gitleaks", project)[0] is None

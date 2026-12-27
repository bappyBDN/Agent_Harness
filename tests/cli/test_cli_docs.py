"""docs/cli-reference.md matches the real `--help` output: every documented flag exists, every flag is documented."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from uesh_cli.main import app

DOC = (Path(__file__).resolve().parents[2] / "docs" / "cli-reference.md").read_text(encoding="utf-8")
FLAG = re.compile(r"(?<![\w-])--[a-z][a-z0-9-]*")
# Typer forces rich styling when GITHUB_ACTIONS / FORCE_COLOR / PY_COLORS is set (decided at import time)
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def sections() -> dict[str, str]:
    out: dict[str, str] = {}
    parts = re.split(r"^### `harness ([a-z\- ]+?)(?: [A-Z_]+)?`\s*$", DOC, flags=re.M)
    for name, body in zip(parts[1::2], parts[2::2]):
        out[name.strip()] = body.split("\n## ")[0]
    return out


SECTIONS = sections()


def help_flags(command: str) -> set[str]:
    result = CliRunner().invoke(app, [*command.split(), "--help"], env={"COLUMNS": "250", "NO_COLOR": "1"},
                                terminal_width=250)
    assert result.exit_code == 0, result.output
    return set(FLAG.findall(ANSI.sub("", result.output))) - {"--help"}


def test_every_command_is_documented():
    def name(c) -> str:
        return c.name or c.callback.__name__.replace("_", "-")

    commands = {name(c) for c in app.registered_commands} | {
        f"{g.name} {name(c)}" for g in app.registered_groups for c in g.typer_instance.registered_commands}
    assert commands <= set(SECTIONS), sorted(commands - set(SECTIONS))


@pytest.mark.parametrize("command", sorted(SECTIONS))
def test_documented_flags_match_help(command):
    documented = set(FLAG.findall(SECTIONS[command].split("Examples:")[0]))
    assert documented == help_flags(command), command

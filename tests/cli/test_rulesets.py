"""Bundled Semgrep rules match exactly the annotated lines of their fixture (no misses, no false positives)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SEMGREP = REPO / ".tools" / "venv" / ("Scripts/semgrep.exe" if sys.platform == "win32" else "bin/semgrep")
RULESETS = REPO / "src" / "uesh_cli" / "rulesets"


@pytest.mark.skipif(not SEMGREP.exists(), reason="pinned semgrep not installed in .tools")
@pytest.mark.parametrize("ruleset, fixture, suffix", [
    ("uesh-python-engineering", "engineering_patterns.py.txt", ".py"),
    ("uesh-python-database", "database_patterns.py.txt", ".py"),
    ("uesh-python-engineering", "system_design_patterns.py.txt", ".py"),
    ("uesh-python-security", "web_security_patterns.py.txt", ".py"),
    ("uesh-js-security", "unsafe_patterns.jsx.txt", ".jsx"),
    ("uesh-js-security", "unsafe_patterns.ts.txt", ".ts"),
    ("uesh-python-security", "checklist_patterns.py.txt", ".py"),
    ("uesh-js-security", "checklist_patterns.ts.txt", ".ts"),
])
def test_ruleset_matches_annotated_fixture(tmp_path, ruleset, fixture, suffix):
    src = REPO / "tests" / "fixtures" / "semgrep" / fixture
    target = tmp_path / ("sample" + suffix)
    shutil.copy(src, target)
    out = subprocess.run([str(SEMGREP), "scan", "--config", str(RULESETS / f"{ruleset}.yaml"), "--json",
                          "--metrics", "off", "--disable-version-check", "--quiet", str(tmp_path)],
                         capture_output=True, timeout=600, shell=False)
    assert out.returncode in (0, 1), out.stderr.decode(errors="replace")[-2000:]
    report = json.loads(out.stdout)
    assert not report.get("errors")
    got = {(r["start"]["line"], re.sub(r"^.*?(uesh\.)", r"\1", r["check_id"])) for r in report["results"]}
    expected = {(i, m.group(1)) for i, line in enumerate(src.read_text().splitlines(), 1)
                if (m := re.search(r"expect: (\S+)", line))}
    assert got == expected

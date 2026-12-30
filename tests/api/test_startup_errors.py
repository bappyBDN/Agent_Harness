"""Start-up failures must be one clear line and never print credentials (Render keeps its logs)."""

from __future__ import annotations

import os
import subprocess
import sys

from sqlalchemy.exc import OperationalError

from uesh_api import manage
from uesh_cli import main as cli_main

URL = "postgresql+psycopg://neondb_owner:npg_FakeSecret123@ep-example-pooler.c-2.aws.neon.tech/harness"
NEON_QUOTA = """connection is bad: connection to server at "2406:da18::1", port 5432 failed: Network is unreachable
Multiple connection attempts failed. All failures were:
- host: 'ep-example-pooler.c-2.aws.neon.tech', port: None, hostaddr: '13.251.17.193': connection failed: connection \
to server at "13.251.17.193", port 5432 failed: ERROR:  Your account or project has exceeded the quota. Upgrade your \
plan to increase limits.
- host: 'ep-example-pooler.c-2.aws.neon.tech', port: None, hostaddr: '18.138.49.39': connection failed: connection \
to server at "18.138.49.39", port 5432 failed: ERROR:  Your account or project has exceeded the quota. Upgrade your \
plan to increase limits.
- host: 'ep-example-pooler.c-2.aws.neon.tech', port: None, hostaddr: '2406:da18::2': connection is bad: \
Network is unreachable password=npg_FakeSecret123"""


def test_neon_quota_error_is_one_line_without_secrets():
    exc = OperationalError("SELECT 1", {}, Exception(NEON_QUOTA))
    line = manage.describe_db_error(exc, URL)
    assert "\n" not in line and "npg_FakeSecret123" not in line and "FakeSecret" not in line
    assert "ep-example-pooler.c-2.aws.neon.tech" in line
    assert line.count("exceeded the quota") == 1  # repeated server messages are reported once
    assert "Neon console > Billing" in line


def test_crash_output_never_shows_local_variables():
    for app in (manage.app, cli_main.app, cli_main.rules_app, cli_main.adapters_app):
        assert app.pretty_exceptions_show_locals is False


def test_bootstrap_with_unreachable_database_prints_one_clean_line():
    env = {**os.environ, "UESH_DATABASE_URL": "postgresql+psycopg://u:npg_FakeSecret123@127.0.0.1:1/harness",
           "UESH_ENVIRONMENT": "dev"}
    r = subprocess.run([sys.executable, "-m", "uesh_api.manage", "bootstrap"], capture_output=True, text=True,
                       env=env, timeout=120)
    out = r.stdout + r.stderr
    assert r.returncode == 1
    assert "FakeSecret" not in out and "Traceback" not in out and "locals" not in out
    assert out.strip().splitlines() == [
        "UESH: cannot connect to the database at 127.0.0.1: the host cannot be reached "
        "(network, firewall, or the database is not running)."]

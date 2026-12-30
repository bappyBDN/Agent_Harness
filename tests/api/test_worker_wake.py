"""The in-process publish worker must not poll the database every few seconds (serverless databases such as Neon
then never suspend): it runs once at start, right after wake_worker(), and otherwise only every idle_interval."""

from __future__ import annotations

import time

from uesh_api.config import Settings
from uesh_api.services import releases


def test_worker_runs_at_start_and_on_wake_but_does_not_poll_while_idle(monkeypatch):
    calls: list[float] = []
    monkeypatch.setattr(releases, "process_pending", lambda factory, settings: calls.append(time.monotonic()) or 0)
    monkeypatch.setattr(releases, "WAKE_RECHECKS", (0.05, 0.1))
    worker = releases.Worker(None, Settings(environment="test"), idle_interval=3600)
    worker.start()
    try:
        time.sleep(0.5)
        assert len(calls) == 1  # once at start, then silent: no 2-second loop
        releases.wake_worker()
        time.sleep(0.5)
        assert len(calls) == 3  # the wake-up and its follow-up check
        time.sleep(0.5)
        assert len(calls) == 3
    finally:
        worker.stop()
        worker.join(timeout=5)
    assert not worker.is_alive()
    releases.wake_worker()  # no worker left: a no-op


def test_idle_interval_is_bounded():
    assert Settings(environment="test").worker_idle_interval_seconds == 3600
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Settings(environment="test", worker_idle_interval_seconds=2)

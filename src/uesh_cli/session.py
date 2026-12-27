"""Local-only SQLite session store (.harness/session.db). Never uploaded."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
  session_id TEXT PRIMARY KEY, project_key TEXT NOT NULL, release_key TEXT, started_at TEXT NOT NULL, ended_at TEXT);
CREATE TABLE IF NOT EXISTS rule_resolutions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, rule_id TEXT, version INTEGER, decision TEXT,
  reason TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS validation_runs (
  run_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, diff_hash TEXT, release_key TEXT, scope TEXT, gate_status TEXT,
  started_at TEXT NOT NULL, completed_at TEXT, report_path TEXT);
CREATE TABLE IF NOT EXISTS check_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, validator TEXT, tool_version TEXT, status TEXT,
  message TEXT, duration_ms INTEGER);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, fingerprint TEXT, rule_id TEXT, version INTEGER,
  severity TEXT, status TEXT, path TEXT, line INTEGER, validator TEXT);
CREATE TABLE IF NOT EXISTS attestations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT NOT NULL, diff_hash TEXT NOT NULL, reviewer TEXT NOT NULL,
  note TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS context_memory (
  id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, sanitized_summary TEXT, source_hash TEXT,
  updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS token_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, stage TEXT, provider TEXT, input_tokens INTEGER,
  output_tokens INTEGER, measurement_source TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, run_id TEXT, diff_hash TEXT, runner TEXT,
  runner_version TEXT, runner_verified INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL,
  authoritative INTEGER NOT NULL DEFAULT 0 CHECK (authoritative = 0), network_isolation TEXT, message TEXT,
  findings TEXT, input_tokens INTEGER, output_tokens INTEGER, token_source TEXT, cost_usd REAL, cost_source TEXT,
  budget TEXT, duration_ms INTEGER, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, event_type TEXT NOT NULL, payload TEXT, created_at TEXT NOT NULL);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SessionStore:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def start(self, project_key: str, release_key: str | None) -> str:
        sid = "ses_" + uuid.uuid4().hex[:12]
        self.db.execute("INSERT INTO sessions VALUES (?,?,?,?,NULL)", (sid, project_key, release_key, now()))
        self.db.commit()
        return sid

    def end(self, sid: str) -> None:
        self.db.execute("UPDATE sessions SET ended_at=? WHERE session_id=?", (now(), sid))
        self.db.commit()

    def event(self, sid: str | None, event_type: str, payload: dict[str, Any]) -> None:
        self.db.execute("INSERT INTO events (session_id,event_type,payload,created_at) VALUES (?,?,?,?)",
                        (sid, event_type, json.dumps(payload)[:20000], now()))
        self.db.commit()

    def resolutions(self, sid: str, rows: list[dict[str, Any]]) -> None:
        self.db.executemany(
            "INSERT INTO rule_resolutions (session_id,rule_id,version,decision,reason,created_at) VALUES (?,?,?,?,?,?)",
            [(sid, r["rule_id"], r["version"], r["decision"], r["reason"], now()) for r in rows])
        self.db.commit()

    def record_run(self, sid: str, report: dict[str, Any], report_path: str) -> None:
        self.db.execute("INSERT INTO validation_runs VALUES (?,?,?,?,?,?,?,?,?)",
                        (report["run_id"], sid, report["scope"]["diff_hash"], report["policy"]["release_key"],
                         report["scope"]["mode"], report["gate"], report["started_at"], report["completed_at"],
                         report_path))
        self.db.executemany(
            "INSERT INTO check_results (run_id,validator,tool_version,status,message,duration_ms) VALUES (?,?,?,?,?,?)",
            [(report["run_id"], c["validator"], c["tool_version"], c["status"], c["message"], c["duration_ms"])
             for c in report["checks"]])
        self.db.executemany(
            "INSERT INTO findings (run_id,fingerprint,rule_id,version,severity,status,path,line,validator) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            [(report["run_id"], f["fingerprint"], f["rule_id"], f["rule_version"], f["severity"], f["status"],
              f["location"]["path"], f["location"]["line"], f["validator"]) for f in report["findings"]])
        self.db.commit()

    def attest(self, rule_id: str, diff_hash: str, reviewer: str, note: str) -> None:
        self.db.execute("INSERT INTO attestations (rule_id,diff_hash,reviewer,note,created_at) VALUES (?,?,?,?,?)",
                        (rule_id, diff_hash, reviewer, note, now()))
        self.db.commit()

    def attested_rules(self, diff_hash: str) -> set[str]:
        rows = self.db.execute("SELECT rule_id FROM attestations WHERE diff_hash=?", (diff_hash,)).fetchall()
        return {r[0] for r in rows}

    def token_estimate(self, sid: str, stage: str, input_tokens: int) -> None:
        self.db.execute("INSERT INTO token_usage (session_id,stage,provider,input_tokens,output_tokens,"
                        "measurement_source,created_at) VALUES (?,?,?,?,?,?,?)",
                        (sid, stage, None, input_tokens, None, "estimate_chars_div_4", now()))
        self.db.commit()

    def record_agent_run(self, sid: str, review: dict[str, Any], run_id: str | None = None) -> None:
        """Store an advisory AI review: the parsed, scrubbed result only - never the packet or the raw reply.
        `authoritative` is fixed at 0 by a CHECK constraint."""
        tokens, cost = review["tokens"], review["cost_usd"]
        self.db.execute(
            "INSERT INTO agent_runs (session_id,run_id,diff_hash,runner,runner_version,runner_verified,status,"
            "authoritative,network_isolation,message,findings,input_tokens,output_tokens,token_source,cost_usd,"
            "cost_source,budget,duration_ms,created_at) VALUES (?,?,?,?,?,?,?,0,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, run_id, review["diff_hash"], review["runner"], review["runner_version"],
             int(bool(review["runner_verified"])), review["status"], review["network_isolation"],
             review["message"][:2000], json.dumps(review["findings"])[:50000], tokens["input"], tokens["output"],
             tokens["source"], cost["value"], cost["source"], json.dumps(review["budget"]), review["duration_ms"],
             now()))
        if tokens["input"] is not None or tokens["output"] is not None:
            self.db.execute("INSERT INTO token_usage (session_id,stage,provider,input_tokens,output_tokens,"
                            "measurement_source,created_at) VALUES (?,?,?,?,?,?,?)",
                            (sid, "ai_review", review["runner"], tokens["input"], tokens["output"], tokens["source"],
                             now()))
        self.db.commit()

    def agent_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        cur = self.db.execute("SELECT id, session_id, run_id, diff_hash, runner, runner_version, runner_verified, "
                              "status, authoritative, network_isolation, message, findings, input_tokens, "
                              "output_tokens, token_source, cost_usd, cost_source, budget, duration_ms, created_at "
                              "FROM agent_runs ORDER BY id DESC LIMIT ?", (limit,))
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def last_run(self) -> dict[str, Any] | None:
        row = self.db.execute("SELECT run_id, gate_status, report_path, completed_at FROM validation_runs "
                              "ORDER BY started_at DESC LIMIT 1").fetchone()
        return {"run_id": row[0], "gate": row[1], "report_path": row[2], "completed_at": row[3]} if row else None

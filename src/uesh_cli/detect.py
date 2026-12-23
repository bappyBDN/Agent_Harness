"""Infer project facts from manifests. Reads files only; never runs project code.

Inferred facts are suggestions: tenancy, risk and data sensitivity are always confirmed by a person.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

PY_FRAMEWORKS = {"fastapi": "fastapi", "django": "django", "flask": "flask", "starlette": "starlette",
                 "sqlalchemy": "sqlalchemy", "langchain": "langchain", "openai": "openai", "anthropic": "anthropic",
                 "pyjwt": "pyjwt", "argon2-cffi": "argon2", "passlib": "passlib", "llama-index": "llamaindex",
                 "sqlmodel": "sqlmodel", "alembic": "alembic", "peewee": "peewee", "tortoise-orm": "tortoise"}
JS_FRAMEWORKS = {"react": "react", "next": "nextjs", "vue": "vue", "express": "express", "@nestjs/core": "nestjs",
                 "svelte": "svelte", "@angular/core": "angular", "jsonwebtoken": "jsonwebtoken", "openai": "openai",
                 "@anthropic-ai/sdk": "anthropic", "langchain": "langchain", "prisma": "prisma",
                 "typeorm": "typeorm", "sequelize": "sequelize", "drizzle-orm": "drizzle", "knex": "knex"}
DB_HINTS = {"psycopg": "postgresql", "psycopg2": "postgresql", "asyncpg": "postgresql", "pg": "postgresql",
            "mysqlclient": "mysql", "pymysql": "mysql", "mysql2": "mysql", "pymongo": "mongodb", "mongoose": "mongodb",
            "sqlite3": "sqlite", "better-sqlite3": "sqlite"}
AI_HINTS = {"openai", "anthropic", "langchain", "llamaindex"}
AUTH_HINTS = {"pyjwt", "argon2", "passlib", "jsonwebtoken"}
WEB_HINTS = {"fastapi", "django", "flask", "starlette", "express", "nestjs", "nextjs"}


def _deps_from_requirements(text: str) -> set[str]:
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)", line)
        if m and not line.startswith("-"):
            out.add(m.group(1).lower().replace("_", "-"))
    return out


def detect(root: Path) -> dict[str, Any]:
    languages: set[str] = set()
    deps: set[str] = set()
    evidence: list[str] = []

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        languages.add("python")
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            for d in data.get("project", {}).get("dependencies", []):
                deps |= _deps_from_requirements(d)
            evidence.append("pyproject.toml")
        except (tomllib.TOMLDecodeError, UnicodeDecodeError):
            evidence.append("pyproject.toml (unparsable)")
    for req in sorted(root.glob("requirements*.txt"))[:5]:
        languages.add("python")
        deps |= _deps_from_requirements(req.read_text(encoding="utf-8", errors="replace"))
        evidence.append(req.name)
    pkg = root / "package.json"
    if pkg.is_file():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8"))
            languages.add("javascript")
            for section in ("dependencies", "devDependencies"):
                deps |= {k.lower() for k in (data.get(section) or {})}
            if "typescript" in deps or (root / "tsconfig.json").is_file():
                languages.add("typescript")
            evidence.append("package.json")
        except (json.JSONDecodeError, UnicodeDecodeError):
            evidence.append("package.json (unparsable)")
    if (root / "go.mod").is_file():
        languages.add("go")
        evidence.append("go.mod")
    if not languages:
        sample = [p for p in root.rglob("*.py") if ".venv" not in p.parts][:1]
        if sample:
            languages.add("python")
            evidence.append("*.py files")

    frameworks = {v for k, v in {**PY_FRAMEWORKS, **JS_FRAMEWORKS}.items() if k in deps}
    database = next((v for k, v in DB_HINTS.items() if k in deps), None)
    suggestions: dict[str, Any] = {"languages": sorted(languages), "frameworks": sorted(frameworks)}
    if database:
        suggestions["database"] = database
    if frameworks & WEB_HINTS:
        suggestions["exposes_api"] = True
    if frameworks & AI_HINTS:
        suggestions["has_ai_tools"] = True
    if frameworks & AUTH_HINTS:
        suggestions["has_auth"] = True
    return {
        "suggested": suggestions,
        "evidence": evidence,
        "must_confirm": ["type", "multi_tenant", "risk_level", "handles_pii", "has_payments"]
                        + [k for k in ("has_auth", "exposes_api", "has_ai_tools") if k not in suggestions],
    }

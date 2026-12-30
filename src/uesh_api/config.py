from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All configuration comes from the environment / .env (see .env.example). No secrets in code."""

    model_config = SettingsConfigDict(env_prefix="UESH_", env_file=".env", extra="ignore")

    environment: Literal["dev", "test", "prod"] = "dev"
    database_url: str = "sqlite:///./var/uesh.db"

    @field_validator("database_url")
    @classmethod
    def _psycopg_driver(cls, v: str) -> str:
        """Hosting providers hand out postgres:// or postgresql:// URLs; this app ships the psycopg 3 driver."""
        for prefix in ("postgres://", "postgresql://"):
            if v.startswith(prefix):
                return "postgresql+psycopg://" + v[len(prefix):]
        return v

    # Sessions & browser security
    cookie_secure: bool = True
    session_ttl_minutes: int = Field(default=480, ge=5, le=1440)
    session_idle_minutes: int = Field(default=60, ge=5, le=480)
    cors_origins: list[str] = ["http://localhost:5173"]
    login_max_attempts: int = 5  # failures for one email from one address
    login_max_attempts_per_ip: int = 30  # failures from one address, any email (password spraying)
    login_max_attempts_per_account: int = 50  # failures for one email, any address (distributed guessing)
    login_concurrent_hashes: int = 4  # password checks at once; each Argon2 check uses about 64 MiB
    login_window_minutes: int = 15
    allow_self_approval: bool = False  # dev-only convenience; refused in prod

    # Publishing
    registry_path: Path = Path("./var/policy-registry")
    registry_remote: str | None = None  # optional git remote to push release tags to
    signing_key_path: Path = Path("./var/keys/release_signing.pem")
    # Alternative to the file: the private key itself, as a secret environment variable (PEM text, or the PEM
    # base64-encoded on one line). Hosts without a persistent disk keep the key here; it is never written to disk.
    signing_key: SecretStr | None = None
    # The public half, written next to the private key at generation. The API reads only this file; in Docker the
    # private key sits on a volume mounted into the setup and worker containers alone.
    signing_public_key_path: Path | None = None
    legacy_signing_key_path: Path | None = None  # Docker only: where older installs kept the key (moved at setup)

    @property
    def public_key_file(self) -> Path:
        return self.signing_public_key_path or self.signing_key_path.with_suffix(".pub")
    run_worker_in_process: bool = True
    # The in-process worker is woken when a release is queued; otherwise it checks the queue only this often.
    # Keep it long on serverless databases (Neon suspends after minutes without queries).
    worker_idle_interval_seconds: float = Field(default=3600.0, ge=60.0, le=86400.0)

    # Limits
    max_upload_bytes: int = 2 * 1024 * 1024
    max_zip_entries: int = 200
    max_zip_uncompressed_bytes: int = 20 * 1024 * 1024

    def check_production_safety(self) -> list[str]:
        problems = []
        if self.environment == "prod":
            if not self.cookie_secure:
                problems.append("UESH_COOKIE_SECURE must be true in prod")
            if self.allow_self_approval:
                problems.append("UESH_ALLOW_SELF_APPROVAL must be false in prod")
            if self.database_url.startswith("sqlite"):
                problems.append("prod requires PostgreSQL (UESH_DATABASE_URL)")
            if any(o == "*" for o in self.cors_origins):
                problems.append("wildcard CORS origin is not allowed")
        return problems


@lru_cache
def get_settings() -> Settings:
    return Settings()

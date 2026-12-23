"""`uesh-admin`: operator commands that must not be exposed over HTTP."""

from __future__ import annotations

import getpass
import os
import time
from pathlib import Path

import typer
from sqlalchemy import func, select

from . import db
from .config import get_settings

app = typer.Typer(no_args_is_help=True, help="UESH control-plane administration")


def _db():
    s = get_settings()
    db.configure(s.database_url)
    return db.session_factory()()


@app.command()
def migrate() -> None:
    """Apply database migrations (alembic upgrade head)."""
    from alembic import command
    from alembic.config import Config

    root = Path(__file__).resolve().parents[2]
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", get_settings().database_url)
    command.upgrade(cfg, "head")
    typer.echo("migrations applied")


@app.command("create-owner")
def create_owner(email: str = typer.Option(...), name: str = typer.Option("Owner")) -> None:
    """Bootstrap the first owner. Refuses once any user exists (no public bootstrap route)."""
    from .models import User, UserRole
    from .security import hash_password, password_problems

    with _db() as s:
        if s.execute(select(func.count()).select_from(User)).scalar_one() > 0:
            typer.echo("refused: users already exist; create further users from the admin panel", err=True)
            raise typer.Exit(1)
        password = os.environ.pop("UESH_BOOTSTRAP_PASSWORD", None)
        if password is None:
            password = getpass.getpass("Owner password: ")
            if getpass.getpass("Repeat password: ") != password:
                typer.echo("passwords do not match", err=True)
                raise typer.Exit(1)
        problems = password_problems(password, email)
        if problems:
            typer.echo("; ".join(problems), err=True)
            raise typer.Exit(1)
        user = User(email=email.lower(), display_name=name, password_hash=hash_password(password),
                    roles=[UserRole(role_key="owner")])
        s.add(user)
        from . import audit

        s.flush()
        audit.record(s, action="user.bootstrap_owner", entity_type="user", entity_id=str(user.id),
                     details={"email": user.email})
        s.commit()
        typer.echo(f"owner {email} created")


@app.command("generate-signing-key")
def generate_signing_key() -> None:
    """Create the Ed25519 release signing key (never overwrites)."""
    from uesh_core.signing import generate_keypair, key_fingerprint

    path = get_settings().signing_key_path
    if path.exists():
        typer.echo(f"refused: {path} already exists", err=True)
        raise typer.Exit(1)
    path.parent.mkdir(parents=True, exist_ok=True)
    pem, pub = generate_keypair()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    typer.echo(f"private key written to {path} (keep it out of git; back it up securely)")
    typer.echo(f"public key (pin this in harness.yaml release.trusted_keys): {pub}")
    typer.echo(f"fingerprint: {key_fingerprint(pub)}")


@app.command()
def seed(path: Path = typer.Option(Path("seed/security")), author_email: str = typer.Option(...)) -> None:
    """Load curated seed content as DRAFTS authored by the given user. Reviews still required."""
    from .seed import load_seed

    with _db() as s:
        summary = load_seed(s, path, author_email)
        s.commit()
    for k, v in summary.items():
        typer.echo(f"{k}: {v}")


@app.command()
def worker(interval: float = 2.0, once: bool = False) -> None:
    """Run the publish worker (use when UESH_RUN_WORKER_IN_PROCESS=false)."""
    from .services.releases import process_pending

    s = get_settings()
    db.configure(s.database_url)
    while True:
        n = process_pending(db.session_factory(), s)
        if n:
            typer.echo(f"processed {n} job(s)")
        if once:
            return
        time.sleep(interval)


@app.command("verify-audit")
def verify_audit() -> None:
    """Verify the audit hash chain."""
    from .audit import verify_chain

    with _db() as s:
        ok, broken = verify_chain(s)
    typer.echo("audit chain OK" if ok else f"audit chain BROKEN at id {broken}")
    raise typer.Exit(0 if ok else 2)


@app.command("public-key")
def public_key() -> None:
    """Print the release public key to pin in projects."""
    from uesh_core.signing import key_fingerprint, load_private_key, public_key_b64

    pub = public_key_b64(load_private_key(get_settings().signing_key_path))
    typer.echo(pub)
    typer.echo(f"fingerprint: {key_fingerprint(pub)}", err=True)


if __name__ == "__main__":
    app()

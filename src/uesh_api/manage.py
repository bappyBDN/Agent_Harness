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

# pretty_exceptions_show_locals: Typer's default crash output prints every local variable, which includes database
# connection parameters (the password) and secrets read from the environment. Never show them.
app = typer.Typer(no_args_is_help=True, help="UESH control-plane administration", pretty_exceptions_show_locals=False)


def describe_db_error(exc: BaseException, database_url: str) -> str:
    """One short, credential-free line for a failed database connection (for logs such as Render's)."""
    import re

    from sqlalchemy.engine import make_url

    try:
        host = make_url(database_url).host or "?"
    except Exception:  # an unparsable URL: never echo it
        host = "?"
    text = str(getattr(exc, "orig", None) or exc)
    server = []
    for m in re.finditer(r"ERROR:\s*([^\n]+)", text):
        msg = m.group(1).strip()
        if msg not in server:
            server.append(msg)
    if server:
        reason = "the server refused the connection: " + " | ".join(server)
    elif "password authentication failed" in text:
        reason = "password authentication failed (check UESH_DATABASE_URL)"
    elif "Network is unreachable" in text or "Connection refused" in text or "timeout" in text.lower():
        reason = "the host cannot be reached (network, firewall, or the database is not running)"
    else:
        reason = type(exc).__name__
    hint = ""
    if "quota" in text.lower():
        hint = (" Neon: the project has used up its plan's allowance; upgrade the plan or wait for the monthly "
                "reset (Neon console > Billing), then redeploy.")
    line = f"UESH: cannot connect to the database at {host}: {reason}.{hint}"
    return re.sub(r"(?i)(password=|npg_)\S+", r"\1***", line)


def main() -> None:
    """Entry point: database connection errors become one clear line and exit code 1, never a traceback."""
    from sqlalchemy.exc import DBAPIError

    try:
        app()
    except DBAPIError as exc:
        if exc.connection_invalidated or "connection" in str(exc).lower():
            typer.echo(describe_db_error(exc, get_settings().database_url), err=True)
            raise SystemExit(1) from None
        raise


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


def _write_public_key(pub: str) -> None:
    target = get_settings().public_key_file
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(pub + "\n", encoding="utf-8")


def _ensure_key_layout() -> None:
    """Move a key left at the old shared location, and make sure the public key file exists."""
    import shutil

    from uesh_core.signing import load_private_key, public_key_b64

    s = get_settings()
    legacy = s.legacy_signing_key_path
    if legacy and legacy.exists() and legacy.resolve() != s.signing_key_path.resolve():
        if s.signing_key_path.exists():
            typer.echo(f"refused to move {legacy}: {s.signing_key_path} already exists; remove one by hand", err=True)
        else:
            s.signing_key_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(legacy, s.signing_key_path)
            os.chmod(s.signing_key_path, 0o600)
            legacy.unlink()
            typer.echo(f"moved the signing key off the shared volume to {s.signing_key_path}")
    if s.signing_key_path.exists():
        _write_public_key(public_key_b64(load_private_key(s.signing_key_path)))


@app.command("new-signing-key-for-env")
def new_signing_key_for_env(out: Path = typer.Option(..., help="file to write the secret value to (new, git-ignored)")) \
        -> None:
    """Create a release signing key for a host without a persistent disk (Render, Fly, ...).

    The private key is written, base64-encoded on one line, to OUT (never printed): paste it into the host's
    secret environment variable UESH_SIGNING_KEY, then delete the file. Only the public key is printed.
    """
    import base64

    from uesh_core.signing import generate_keypair, key_fingerprint

    if out.exists():
        typer.echo(f"refused: {out} already exists", err=True)
        raise typer.Exit(1)
    out.parent.mkdir(parents=True, exist_ok=True)
    pem, pub = generate_keypair()
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(base64.b64encode(pem).decode("ascii") + "\n")
    typer.echo(f"secret written to {out}: paste its content into UESH_SIGNING_KEY, then delete the file")
    typer.echo(f"public key (projects pin this): {pub}")
    typer.echo(f"fingerprint: {key_fingerprint(pub)}")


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
    _write_public_key(pub)
    typer.echo(f"private key written to {path} (keep it out of git; back it up securely)")
    typer.echo(f"public key (pin this in harness.yaml release.trusted_keys): {pub}")
    typer.echo(f"fingerprint: {key_fingerprint(pub)}")


@app.command()
def seed(path: list[Path] = typer.Option([Path("seed/security"), Path("seed/engineering")], help="seed folder(s)"),
         author_email: str = typer.Option(...)) -> None:
    """Load curated seed content as DRAFTS authored by the given user. Reviews still required."""
    from .seed import load_seeds

    with _db() as s:
        summary = load_seeds(s, path, author_email)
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


@app.command("reassign-seed-drafts")
def reassign_seed_drafts_cmd() -> None:
    """Move untouched, unreviewed seed drafts to the system account so the owner can review them. Audited."""
    from .seed import reassign_seed_drafts

    with _db() as s:
        moved = reassign_seed_drafts(s)
        s.commit()
    typer.echo("reassigned to the system account: " + ", ".join(f"{k} {n}" for k, n in moved.items()))


@app.command()
def bootstrap(seed_content: bool = typer.Option(False, "--seed/--no-seed", help="also load seed drafts, authored by a disabled system account")) \
        -> None:
    """Idempotent first-run setup for containers: migrate, create the signing key and the first owner if missing.

    The owner is created only when no user exists and UESH_BOOTSTRAP_OWNER_EMAIL and UESH_BOOTSTRAP_PASSWORD are
    set; the password is read from the environment and never printed. Safe to run on every start.
    """
    from .models import User

    from uesh_core.signing import key_fingerprint

    from .services import signing_keys

    migrate()
    settings = get_settings()
    if signing_keys.from_environment(settings):
        try:
            pub = signing_keys.public_key(settings)
        except ValueError as exc:
            typer.echo(f"UESH_SIGNING_KEY is not usable: {exc}", err=True)
            raise typer.Exit(1)
        typer.echo(f"signing key from UESH_SIGNING_KEY (fingerprint {key_fingerprint(pub)})")
    else:
        _ensure_key_layout()
        if settings.signing_key_path.exists():
            typer.echo("signing key present")
        else:
            generate_signing_key()
    from .services.releases import restore_registry

    with _db() as s:
        for note in restore_registry(s, settings):  # no-op when the registry already holds every release
            typer.echo(f"registry: {note}")
    email = os.environ.get("UESH_BOOTSTRAP_OWNER_EMAIL", "").strip()
    with _db() as s:
        users = s.execute(select(func.count()).select_from(User)).scalar_one()
    if users == 0:
        if not email or not os.environ.get("UESH_BOOTSTRAP_PASSWORD"):
            typer.echo("no users yet: set UESH_BOOTSTRAP_OWNER_EMAIL and UESH_BOOTSTRAP_PASSWORD, or run "
                       "`uesh-admin create-owner` interactively", err=True)
            return
        create_owner(email=email, name="Owner")
    else:
        os.environ.pop("UESH_BOOTSTRAP_PASSWORD", None)
        typer.echo(f"{users} user(s) exist; owner bootstrap skipped")
    if seed_content:
        from .seed import ensure_seed_author

        with _db() as s:
            author = ensure_seed_author(s)
            s.commit()
        # Authored by a disabled system account, so the owner (or any reviewer) can approve the drafts without
        # breaking the no-self-approval rule.
        seed(path=[Path("seed/security"), Path("seed/engineering")], author_email=author)
        # Opt-in: the operator decides at install time that the curated content is approved (audited per version).
        if os.environ.get("UESH_APPROVE_CURATED", "").strip().lower() in ("1", "true", "yes"):
            reviewer = email or _sole_owner_email()
            if reviewer:
                try:
                    approve_curated_cmd(reviewer_email=reviewer, release=True)
                except typer.Exit:  # never block start-up; the content stays in review instead
                    typer.echo("curated content left for review in the panel", err=True)
            else:
                typer.echo("UESH_APPROVE_CURATED is set but no single owner is known; run "
                           "`uesh-admin approve-curated --reviewer-email ...`", err=True)


def _sole_owner_email() -> str:
    from .models import User, UserRole

    with _db() as s:
        owners = s.execute(select(User.email).join(UserRole).where(UserRole.role_key == "owner",
                                                                   User.status == "active")).scalars().all()
    return owners[0] if len(owners) == 1 else ""


@app.command("approve-curated")
def approve_curated_cmd(reviewer_email: str = typer.Option(..., help="active owner or security_reviewer who approves"),
                        release: bool = typer.Option(True, "--release/--no-release",
                                                     help="also queue a signed release of the approved content")) -> None:
    """Approve the curated rules, guides, packs and agents shipped with UESH, as the named reviewer. Audited.

    Only content the system account wrote and nobody edited is approved; edited drafts keep needing a review.
    """
    from .seed import approve_curated

    with _db() as s:
        try:
            result = approve_curated(s, reviewer_email, release=release)
        except ValueError as exc:
            typer.echo(f"refused: {exc}", err=True)
            raise typer.Exit(1) from None
        s.commit()
    approved = result["approved"]
    typer.echo("approved: " + ", ".join(f"{k} {n}" for k, n in approved.items()))  # type: ignore[union-attr]
    for line in result["skipped"]:  # type: ignore[union-attr]
        typer.echo(f"skipped: {line}")
    if result["release"]:
        typer.echo(f"release {result['release']} approved and queued; the worker signs and publishes it")


@app.command("set-superadmin")
def set_superadmin(email: str = typer.Option(...), name: str = typer.Option("Super admin"),
                   disable_others: bool = typer.Option(True, "--disable-others/--keep-others",
                                                       help="disable every other account and end its sessions")) -> None:
    """Make EMAIL the only active admin: create or update it with the owner role and a new password.

    The password comes from UESH_SUPERADMIN_PASSWORD (or a prompt) and is never printed. Other accounts are
    disabled and lose their roles, but are not deleted, so the audit trail and approval history keep their names.
    Audited.
    """
    from . import audit
    from .db import utcnow
    from .models import AuthSession, User, UserRole
    from .seed import SEED_AUTHOR_EMAIL
    from .security import hash_password, password_problems

    email = email.strip().lower()
    password = os.environ.pop("UESH_SUPERADMIN_PASSWORD", None)
    if password is None:
        password = getpass.getpass("Password: ")
        if getpass.getpass("Repeat password: ") != password:
            typer.echo("passwords do not match", err=True)
            raise typer.Exit(1)
    problems = password_problems(password, email)
    if problems:
        typer.echo("; ".join(problems), err=True)
        raise typer.Exit(1)
    with _db() as s:
        user = s.execute(select(User).where(User.email == email)).scalar_one_or_none()
        created = user is None
        if created:
            user = User(email=email, display_name=name, password_hash=hash_password(password), roles=[])
            s.add(user)
            s.flush()
        user.password_hash, user.status, user.display_name = hash_password(password), "active", name
        user.roles = [UserRole(role_key="owner")]
        disabled = []
        now = utcnow()
        for other in s.execute(select(User).where(User.id != user.id)).scalars():
            for sess in s.execute(select(AuthSession).where(AuthSession.user_id == other.id,
                                                            AuthSession.revoked_at.is_(None))).scalars():
                sess.revoked_at = now if disable_others else sess.revoked_at
            if disable_others and other.email != SEED_AUTHOR_EMAIL and (other.status == "active" or other.roles):
                other.status = "disabled"
                other.roles = []  # no admin rights left; the row stays so history keeps its name
                disabled.append(other.email)
        for sess in s.execute(select(AuthSession).where(AuthSession.user_id == user.id,
                                                        AuthSession.revoked_at.is_(None))).scalars():
            sess.revoked_at = now  # the password changed: sign in again
        s.flush()
        audit.record(s, action="user.superadmin_set", entity_type="user", entity_id=str(user.id),
                     details={"email": email, "created": created, "disabled": disabled})
        s.commit()
    typer.echo(f"{email} is the owner ({'created' if created else 'updated'}); disabled {len(disabled)} other account(s)")


@app.command("verify-audit")
def verify_audit() -> None:
    """Verify the audit hash chain, and the audit rows recorded in the release registry's commits."""
    from .audit import ANCHOR_RE, verify_anchors, verify_chain
    from .services.releases import registry_messages

    messages = registry_messages(get_settings().registry_path)
    with _db() as s:
        ok, broken = verify_chain(s)
        problems = verify_anchors(s, messages)
    typer.echo("audit chain OK" if ok else f"audit chain BROKEN at id {broken}")
    anchors = len(ANCHOR_RE.findall(messages))
    if problems:
        for p in problems:
            typer.echo(f"registry anchor MISMATCH: {p}")
    else:
        typer.echo(f"registry anchors OK ({anchors} checked)")
    raise typer.Exit(0 if ok and not problems else 2)


@app.command("public-key")
def public_key() -> None:
    """Print the release public key to pin in projects."""
    from uesh_core.signing import key_fingerprint

    from .services import signing_keys

    pub = signing_keys.public_key(get_settings())
    if pub is None:
        typer.echo("no signing key: set UESH_SIGNING_KEY or run `uesh-admin generate-signing-key`", err=True)
        raise typer.Exit(1)
    typer.echo(pub)
    typer.echo(f"fingerprint: {key_fingerprint(pub)}", err=True)


if __name__ == "__main__":
    main()

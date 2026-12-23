"""Create a throwaway local development instance (never for production).

    python scripts/dev_bootstrap.py

Uses UESH_DATABASE_URL (default sqlite:///./var/uesh.db). Creates four users with distinct roles so the
two-person review rules can be exercised, generates random passwords and writes them to
var/dev-credentials.txt (git-ignored). Seed content is loaded as drafts; nothing is approved for you.
"""

from __future__ import annotations

import os
import secrets
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
os.environ.setdefault("UESH_ENVIRONMENT", "dev")

from sqlalchemy import func, select  # noqa: E402

from uesh_api import audit, db  # noqa: E402
from uesh_api.config import get_settings  # noqa: E402
from uesh_api.models import User, UserRole  # noqa: E402
from uesh_api.security import hash_password  # noqa: E402
from uesh_api.seed import DEFAULT_SEED_ROOTS, load_seeds  # noqa: E402

USERS = [
    ("owner@uesh.local", "Olu Owner", ["owner"]),
    ("author@uesh.local", "Ari Author", ["rule_author"]),
    ("reviewer@uesh.local", "Rey Reviewer", ["security_reviewer"]),
    ("releaser@uesh.local", "Remi Releaser", ["release_manager"]),
]


def main() -> None:
    settings = get_settings()
    if settings.environment == "prod":
        sys.exit("refused: dev_bootstrap is for local development only")
    Path("var").mkdir(exist_ok=True)
    manage = [sys.executable, "-m", "uesh_api.manage"]
    subprocess.run([*manage, "migrate"], check=True)
    if not settings.signing_key_path.exists():
        subprocess.run([*manage, "generate-signing-key"], check=True)
    db.configure(settings.database_url)
    with db.session_factory()() as s:
        if s.execute(select(func.count()).select_from(User)).scalar_one():
            sys.exit("users already exist; delete var/ to start over")
        lines = []
        for email, name, roles in USERS:
            pw = secrets.token_urlsafe(15)
            u = User(email=email, display_name=name, password_hash=hash_password(pw),
                     roles=[UserRole(role_key=r) for r in roles])
            s.add(u)
            s.flush()
            audit.record(s, action="user.dev_bootstrap", entity_type="user", entity_id=str(u.id),
                         details={"email": email, "roles": roles})
            lines.append(f"{email}\t{pw}\t{','.join(roles)}")
        s.commit()
        summary = load_seeds(s, [ROOT / r for r in DEFAULT_SEED_ROOTS], "author@uesh.local")
        s.commit()
    cred = Path("var/dev-credentials.txt")
    cred.write_text("# local development only\n" + "\n".join(lines) + "\n", encoding="utf-8")
    try:
        cred.chmod(0o600)
    except OSError as exc:  # e.g. filesystems without POSIX modes; the file stays in the git-ignored var/
        print(f"note: could not restrict permissions on {cred}: {exc}")
    print(f"seeded drafts: {summary}")
    print(f"credentials written to {cred.resolve()}")


if __name__ == "__main__":
    main()

"""normalize review decisions into one approvals table with typed foreign keys

Before: `approvals` pointed at its target with a free-form (entity_type, entity_version_id) pair that the database
could not check, and every reviewed row also carried copies of the latest decision (reviewed_by, reviewed_at,
review_note). Releases and exceptions kept their decisions only in those copies.

After: every decision, whatever was reviewed, is one append-only row in `approvals`. A typed, RESTRICT foreign key
names the target, and a check constraint requires exactly one. The copies are gone; the latest decision is read
from `approvals`. Existing history is carried over in both directions.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-23 19:00:00
"""
import hashlib
import json
import uuid

from alembic import op
import sqlalchemy as sa

import uesh_api.db

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

UTC = uesh_api.db.UTCDateTime(timezone=True)
SQLITE_NAMES = {"fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s"}

# entity_type used by the old rows -> (typed column, target table)
VERSION_TARGETS = {
    "rule": ("rule_version_id", "rule_versions"),
    "document": ("document_version_id", "knowledge_document_versions"),
    "pack": ("pack_version_id", "rule_pack_versions"),
    "agent": ("agent_version_id", "agent_versions"),
}
OTHER_TARGETS = {"release": ("release_id", "releases"), "exception": ("exception_id", "policy_exceptions")}
ALL_TARGETS = {**VERSION_TARGETS, **OTHER_TARGETS}
ONE_TARGET = " + ".join(f"CASE WHEN {col} IS NULL THEN 0 ELSE 1 END" for col, _ in ALL_TARGETS.values()) + " = 1"
REVIEWED_TABLES = [t for _, t in ALL_TARGETS.values()]

approvals = sa.table(
    "approvals", sa.column("id", sa.Uuid()), sa.column("content_hash", sa.String()), sa.column("decision", sa.String()),
    sa.column("reviewer_id", sa.Uuid()), sa.column("note", sa.Text()), sa.column("decided_at", UTC),
    *(sa.column(col, sa.Uuid()) for col, _ in ALL_TARGETS.values()),
)


def _batch(table: str):
    return op.batch_alter_table(table, recreate="auto", naming_convention=SQLITE_NAMES)


def _exception_hash(row) -> str:
    # Same as uesh_api.services.artifacts.exception_hash; migrations do not import application code.
    body = {"rule_version_id": str(row.rule_version_id), "project_key": row.project_key,
            "path_globs": row.path_globs or [], "reason": row.reason, "expires_at": row.expires_at.isoformat()}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def upgrade() -> None:
    bind = op.get_bind()

    # 1. typed target columns on approvals
    with _batch("approvals") as b:
        for col, target in ALL_TARGETS.values():
            b.add_column(sa.Column(col, sa.Uuid(), nullable=True))
            b.create_foreign_key(f"fk_approvals_{col}_{target}", target, [col], ["id"], ondelete="RESTRICT")

    # 2. carry the old polymorphic references over
    for entity_type, (col, _) in VERSION_TARGETS.items():
        bind.execute(sa.text(f"UPDATE approvals SET {col} = entity_version_id WHERE entity_type = :t"),
                     {"t": entity_type})
    unknown = bind.execute(sa.text(
        "SELECT count(*) FROM approvals WHERE " + " AND ".join(f"{c} IS NULL" for c, _ in ALL_TARGETS.values())
    )).scalar_one()
    if unknown:
        raise RuntimeError(f"{unknown} approvals rows have an unknown entity_type; refusing to drop them")

    # 3. drop the untyped reference; require exactly one target
    with _batch("approvals") as b:
        b.drop_index("ix_approvals_entity_version_id")
        b.drop_column("entity_type")
        b.drop_column("entity_version_id")
        b.create_check_constraint("ck_approvals_one_target", ONE_TARGET)
        for col, _ in ALL_TARGETS.values():
            b.create_index(f"ix_approvals_{col}", [col])
        b.create_index("ix_approvals_reviewer_id", ["reviewer_id"])

    # 4. decisions that lived only in copied columns become approvals rows
    def copy_decisions(table: str, col: str, hash_of) -> None:
        t = sa.table(table, sa.column("id", sa.Uuid()), sa.column("state", sa.String()),
                     sa.column("reviewed_by", sa.Uuid()), sa.column("reviewed_at", UTC),
                     sa.column("review_note", sa.Text()), *extra_columns.get(table, ()))
        recorded = {r[0] for r in bind.execute(sa.select(getattr(approvals.c, col)).where(
            getattr(approvals.c, col).is_not(None)))}
        for row in bind.execute(sa.select(t).where(t.c.reviewed_by.is_not(None))):
            if row.id in recorded:
                continue
            decision = "rejected" if row.state == "rejected" else "approved"
            bind.execute(approvals.insert().values(
                id=uuid.uuid4(), content_hash=hash_of(row), decision=decision, reviewer_id=row.reviewed_by,
                note=row.review_note or "", decided_at=row.reviewed_at, **{col: row.id}))

    extra_columns = {
        "releases": (sa.column("snapshot_hash", sa.String()),),
        "policy_exceptions": (sa.column("rule_version_id", sa.Uuid()), sa.column("project_key", sa.String()),
                              sa.column("path_globs", uesh_api.db.JSONType), sa.column("reason", sa.Text()),
                              sa.column("expires_at", UTC)),
        **{t: (sa.column("content_hash", sa.String()),) for _, t in VERSION_TARGETS.values()},
    }
    for _, (col, table) in VERSION_TARGETS.items():
        copy_decisions(table, col, lambda r: r.content_hash or "")
    copy_decisions("releases", "release_id", lambda r: r.snapshot_hash)
    copy_decisions("policy_exceptions", "exception_id", _exception_hash)

    # 5. the copies go; approvals is the only source
    for table in REVIEWED_TABLES:
        with _batch(table) as b:
            b.drop_column("reviewed_by")
            b.drop_column("reviewed_at")
            b.drop_column("review_note")


def downgrade() -> None:
    bind = op.get_bind()
    for table in REVIEWED_TABLES:
        with _batch(table) as b:
            b.add_column(sa.Column("reviewed_by", sa.Uuid(), nullable=True))
            b.add_column(sa.Column("reviewed_at", UTC, nullable=True))
            b.add_column(sa.Column("review_note", sa.Text(), nullable=False, server_default=""))
            b.create_foreign_key(f"fk_{table}_reviewed_by_users", "users", ["reviewed_by"], ["id"], ondelete="RESTRICT")

    # latest decision back into the copies
    for col, table in ALL_TARGETS.values():
        t = sa.table(table, sa.column("id", sa.Uuid()), sa.column("reviewed_by", sa.Uuid()),
                     sa.column("reviewed_at", UTC), sa.column("review_note", sa.Text()))
        latest: dict = {}
        for a in bind.execute(sa.select(approvals).where(getattr(approvals.c, col).is_not(None))
                              .order_by(approvals.c.decided_at)):
            latest[getattr(a, col)] = a
        for target_id, a in latest.items():
            bind.execute(t.update().where(t.c.id == target_id).values(
                reviewed_by=a.reviewer_id, reviewed_at=a.decided_at, review_note=a.note))

    # the old schema had no place for release and exception decisions
    bind.execute(sa.text("DELETE FROM approvals WHERE release_id IS NOT NULL OR exception_id IS NOT NULL"))

    with _batch("approvals") as b:
        b.add_column(sa.Column("entity_type", sa.String(length=40), nullable=True))
        b.add_column(sa.Column("entity_version_id", sa.Uuid(), nullable=True))
    for entity_type, (col, _) in VERSION_TARGETS.items():
        bind.execute(sa.text(f"UPDATE approvals SET entity_type = :t, entity_version_id = {col} "
                             f"WHERE {col} IS NOT NULL"), {"t": entity_type})
    with _batch("approvals") as b:
        b.drop_constraint("ck_approvals_one_target", type_="check")
        b.drop_index("ix_approvals_reviewer_id")
        for col, _ in ALL_TARGETS.values():
            b.drop_index(f"ix_approvals_{col}")
            b.drop_column(col)  # its foreign key goes with it, whatever the database named it
        b.alter_column("entity_type", nullable=False)
        b.alter_column("entity_version_id", nullable=False)
        b.create_index("ix_approvals_entity_version_id", ["entity_version_id"])

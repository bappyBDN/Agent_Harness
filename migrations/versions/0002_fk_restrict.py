"""explicit RESTRICT delete behaviour on every foreign key that had none

Policy history is append-only and users are disabled, never deleted, so a referenced row must never disappear
underneath the rows that point at it. RESTRICT makes that a database guarantee instead of an application habit.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-23 16:00:00
"""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

# (table, column, referenced table, referenced column). Listed explicitly: migrations never import models.
FOREIGN_KEYS = [
    ("rule_categories", "parent_id", "rule_categories", "id"),
    ("agents", "created_by", "users", "id"),
    ("approvals", "reviewer_id", "users", "id"),
    ("import_batches", "created_by", "users", "id"),
    ("knowledge_documents", "collection_id", "knowledge_collections", "id"),
    ("knowledge_documents", "created_by", "users", "id"),
    ("releases", "created_by", "users", "id"),
    ("releases", "parent_release_id", "releases", "id"),
    ("releases", "reviewed_by", "users", "id"),
    ("releases", "rollback_of_id", "releases", "id"),
    ("rule_packs", "created_by", "users", "id"),
    ("rules", "category_id", "rule_categories", "id"),
    ("rules", "created_by", "users", "id"),
    ("agent_versions", "authored_by", "users", "id"),
    ("agent_versions", "reviewed_by", "users", "id"),
    ("knowledge_document_versions", "authored_by", "users", "id"),
    ("knowledge_document_versions", "reviewed_by", "users", "id"),
    ("publish_jobs", "release_id", "releases", "id"),
    ("publish_jobs", "requested_by", "users", "id"),
    ("rule_pack_versions", "authored_by", "users", "id"),
    ("rule_pack_versions", "reviewed_by", "users", "id"),
    ("rule_versions", "authored_by", "users", "id"),
    ("rule_versions", "reviewed_by", "users", "id"),
    ("policy_exceptions", "requested_by", "users", "id"),
    ("policy_exceptions", "reviewed_by", "users", "id"),
    ("policy_exceptions", "revoked_by", "users", "id"),
    ("policy_exceptions", "rule_version_id", "rule_versions", "id"),
    ("rule_knowledge_links", "document_version_id", "knowledge_document_versions", "id"),
    ("rule_pack_items", "rule_version_id", "rule_versions", "id"),
    ("release_items", "agent_version_id", "agent_versions", "id"),
    ("release_items", "document_version_id", "knowledge_document_versions", "id"),
    ("release_items", "exception_id", "policy_exceptions", "id"),
    ("release_items", "pack_version_id", "rule_pack_versions", "id"),
    ("release_items", "rule_version_id", "rule_versions", "id"),
]

# SQLite foreign keys are unnamed; batch mode uses this convention to address them while rebuilding tables.
SQLITE_NAMES = {"fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s"}


def _pg_name(bind, table: str, column: str) -> str:
    for fk in sa.inspect(bind).get_foreign_keys(table):
        if fk["constrained_columns"] == [column]:
            return fk["name"]
    raise RuntimeError(f"foreign key {table}.{column} not found")


def _apply(ondelete: str | None) -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        tables: dict[str, list[tuple[str, str, str]]] = {}
        for table, column, ref_table, ref_column in FOREIGN_KEYS:
            tables.setdefault(table, []).append((column, ref_table, ref_column))
        for table, fks in tables.items():
            with op.batch_alter_table(table, recreate="always", naming_convention=SQLITE_NAMES) as batch:
                for column, ref_table, ref_column in fks:
                    name = f"fk_{table}_{column}_{ref_table}"
                    batch.drop_constraint(name, type_="foreignkey")
                    batch.create_foreign_key(name, ref_table, [column], [ref_column], ondelete=ondelete)
        return
    for table, column, ref_table, ref_column in FOREIGN_KEYS:
        name = _pg_name(bind, table, column)
        op.drop_constraint(name, table, type_="foreignkey")
        op.create_foreign_key(name, table, ref_table, [column], [ref_column], ondelete=ondelete)


def upgrade() -> None:
    _apply("RESTRICT")


def downgrade() -> None:
    _apply(None)

"""Corrections automatiques (table remediations), verrouillée comme les autres (RLS, aucun droit anon).

Revision ID: 0004
Revises: 0003
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

LOCK_SQL = """
DO $$
DECLARE r text;
BEGIN
    ALTER TABLE public.remediations ENABLE ROW LEVEL SECURITY;
    FOREACH r IN ARRAY ARRAY['anon', 'authenticated'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('REVOKE ALL ON public.remediations FROM %I', r);
        END IF;
    END LOOP;
END $$;
"""


def upgrade() -> None:
    op.create_table(
        "remediations",
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("requested_by", sa.Uuid(), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "queued",
                "running",
                "completed",
                "no_changes",
                "failed",
                name="remediationstatus",
                native_enum=False,
                length=16,
            ),
            nullable=False,
        ),
        sa.Column("items", sa.JSON(), nullable=False),
        sa.Column("branch", sa.String(length=120), nullable=True),
        sa.Column("pr_url", sa.String(length=300), nullable=True),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["project_id"], ["projects.id"], name=op.f("fk_remediations_project_id_projects"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"], ["users.id"], name=op.f("fk_remediations_requested_by_users"), ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["scan_id"], ["scans.id"], name=op.f("fk_remediations_scan_id_scans"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_remediations")),
    )
    op.create_index(op.f("ix_remediations_created_at"), "remediations", ["created_at"], unique=False)
    op.create_index(op.f("ix_remediations_project_id"), "remediations", ["project_id"], unique=False)
    op.create_index(op.f("ix_remediations_scan_id"), "remediations", ["scan_id"], unique=False)
    op.create_index(op.f("ix_remediations_status"), "remediations", ["status"], unique=False)
    if op.get_context().dialect.name == "postgresql":
        op.execute(LOCK_SQL)


def downgrade() -> None:
    op.drop_index(op.f("ix_remediations_status"), table_name="remediations")
    op.drop_index(op.f("ix_remediations_scan_id"), table_name="remediations")
    op.drop_index(op.f("ix_remediations_project_id"), table_name="remediations")
    op.drop_index(op.f("ix_remediations_created_at"), table_name="remediations")
    op.drop_table("remediations")

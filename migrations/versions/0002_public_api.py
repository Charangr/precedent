"""public API: api_keys, usage_daily, feedback; scan_events.api_key_id

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-05
"""
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "api_keys",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("email", sa.String(254), nullable=False),
        sa.Column("prefix", sa.String(16), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False),
        sa.Column("monthly_quota", sa.Integer(), nullable=False),
        sa.Column("rate_per_minute", sa.Integer(), nullable=False),
        sa.Column("policy", sa.JSON(), nullable=False),
        sa.Column("webhook_url", sa.String(500)),
        sa.Column("webhook_secret", sa.String(80)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_api_keys_key_hash", "api_keys", ["key_hash"], unique=True)

    op.create_table(
        "usage_daily",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("api_key_id", sa.Integer(), sa.ForeignKey("api_keys.id", ondelete="CASCADE"), nullable=False),
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("scans", sa.Integer(), nullable=False),
        sa.Column("blocked", sa.Integer(), nullable=False),
        sa.UniqueConstraint("api_key_id", "day", name="uq_usage_key_day"),
    )
    op.create_index("ix_usage_daily_api_key_id", "usage_daily", ["api_key_id"])

    op.create_table(
        "feedback",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("event_id", sa.Integer(), sa.ForeignKey("scan_events.id", ondelete="CASCADE"), nullable=False),
        sa.Column("api_key_id", sa.Integer(), sa.ForeignKey("api_keys.id", ondelete="SET NULL")),
        sa.Column("label", sa.String(20), nullable=False),
        sa.Column("comment", sa.Text()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_feedback_event_id", "feedback", ["event_id"])

    # batch mode so the ALTER also works on SQLite
    with op.batch_alter_table("scan_events") as batch:
        batch.add_column(sa.Column("api_key_id", sa.Integer()))
        batch.create_foreign_key("fk_scan_events_api_key", "api_keys", ["api_key_id"], ["id"], ondelete="SET NULL")
        batch.create_index("ix_scan_events_api_key_id", ["api_key_id"])


def downgrade() -> None:
    with op.batch_alter_table("scan_events") as batch:
        batch.drop_index("ix_scan_events_api_key_id")
        batch.drop_constraint("fk_scan_events_api_key", type_="foreignkey")
        batch.drop_column("api_key_id")
    op.drop_table("feedback")
    op.drop_table("usage_daily")
    op.drop_table("api_keys")

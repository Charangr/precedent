"""initial schema: incidents, guard_rules, scan_events

Revision ID: 0001
Revises:
Create Date: 2026-12-05
"""
import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "incidents",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("url", sa.String(1000)),
        sa.Column("source_text", sa.Text(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("incident_type", sa.String(40), nullable=False),
        sa.Column("organization", sa.String(200)),
        sa.Column("incident_date", sa.String(10)),
        sa.Column("severity", sa.String(10), nullable=False),
        sa.Column("stakeholders", sa.JSON(), nullable=False),
        sa.Column("sector", sa.String(40), nullable=False),
        sa.Column("attack_pattern", sa.String(40)),
        sa.Column("extractor", sa.String(80), nullable=False),
        sa.Column("reasoning", sa.Text()),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("risk_band", sa.String(10), nullable=False),
        sa.Column("harm", sa.Float(), nullable=False),
        sa.Column("stakeholder_impact", sa.Float(), nullable=False),
        sa.Column("accountability", sa.Float(), nullable=False),
        sa.Column("score_reasons", sa.JSON(), nullable=False),
        sa.Column("robustness", sa.Float()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    for col in ("incident_type", "organization", "sector", "risk_score", "risk_band"):
        op.create_index(f"ix_incidents_{col}", "incidents", [col])

    op.create_table(
        "guard_rules",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("pattern", sa.String(500), nullable=False),
        sa.Column("is_regex", sa.Boolean(), nullable=False),
        sa.Column("severity", sa.String(10), nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("hits", sa.Integer(), nullable=False),
        sa.Column("incident_id", sa.Integer(), sa.ForeignKey("incidents.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_guard_rules_status", "guard_rules", ["status"])

    op.create_table(
        "scan_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("mode", sa.String(10), nullable=False),
        sa.Column("verdict", sa.String(10), nullable=False),
        sa.Column("risk", sa.Float(), nullable=False),
        sa.Column("tier", sa.String(12), nullable=False),
        sa.Column("latency_ms", sa.Float(), nullable=False),
        sa.Column("input_sha256", sa.String(64), nullable=False),
        sa.Column("redacted_preview", sa.String(300), nullable=False),
        sa.Column("findings", sa.JSON(), nullable=False),
        sa.Column("llm_rationale", sa.Text()),
    )
    op.create_index("ix_scan_events_created_at", "scan_events", ["created_at"])
    op.create_index("ix_scan_events_verdict", "scan_events", ["verdict"])


def downgrade() -> None:
    op.drop_table("scan_events")
    op.drop_table("guard_rules")
    for col in ("incident_type", "organization", "sector", "risk_score", "risk_band"):
        op.drop_index(f"ix_incidents_{col}", table_name="incidents")
    op.drop_table("incidents")

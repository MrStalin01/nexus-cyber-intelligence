"""intel cache

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-14 21:40:00
"""
from alembic import op
import sqlalchemy as sa
import nexus.db.models


revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('intel_cache',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('kind', sa.String(length=16), nullable=False),
    sa.Column('value', sa.String(length=512), nullable=False),
    sa.Column('source', sa.String(length=32), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('data', sa.JSON(), nullable=True),
    sa.Column('error', sa.Text(), nullable=True),
    sa.Column('fetched_at', nexus.db.models.TZDateTime(timezone=True), nullable=False),
    sa.Column('requested_by', sa.String(length=64), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('kind', 'value', 'source', name='uq_intel_kind_value_source')
    )
    op.create_index(op.f('ix_intel_cache_kind'), 'intel_cache', ['kind'], unique=False)
    op.create_index(op.f('ix_intel_cache_value'), 'intel_cache', ['value'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_intel_cache_value'), table_name='intel_cache')
    op.drop_index(op.f('ix_intel_cache_kind'), table_name='intel_cache')
    op.drop_table('intel_cache')

"""forensic analyses: resultados de File Forensics (sin el fichero)

Revision ID: 0005
Revises: 0004
"""

import sqlalchemy as sa
from alembic import op

from nexus.db.models import TZDateTime

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "forensic_analyses",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("md5", sa.String(32), nullable=False),
        sa.Column("sha1", sa.String(40), nullable=False),
        sa.Column("file_type", sa.String(300), nullable=True),
        sa.Column("indicators", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.String(64), nullable=False),
        sa.Column("created_at", TZDateTime(), nullable=False),
    )
    op.create_index("ix_forensic_analyses_sha256", "forensic_analyses", ["sha256"])


def downgrade() -> None:
    op.drop_index("ix_forensic_analyses_sha256", "forensic_analyses")
    op.drop_table("forensic_analyses")

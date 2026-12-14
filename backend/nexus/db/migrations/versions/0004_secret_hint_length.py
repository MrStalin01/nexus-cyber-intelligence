"""secret hint length: la pista de MISP/OpenCTI incluye la URL de la instancia

Revision ID: 0004
Revises: 0003
"""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("api_secrets") as b:
        b.alter_column("hint", existing_type=sa.String(16), type_=sa.String(300), existing_nullable=False)


def downgrade() -> None:
    with op.batch_alter_table("api_secrets") as b:
        b.alter_column("hint", existing_type=sa.String(300), type_=sa.String(16), existing_nullable=False)

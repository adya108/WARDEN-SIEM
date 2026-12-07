"""WARDEN initial and advanced SOC schema baseline.

Revision ID: 001_warden_schema
Revises:
Create Date: 2026-12-07
"""

from alembic import op
from app.database import Base
import app.models  # noqa: F401

revision = "001_warden_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)

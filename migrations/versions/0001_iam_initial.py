"""iam 初始表：员工、角色、权限点、角色绑定、令牌、会话、审计事件。

Revision ID: 0001_iam_initial
Revises:
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001_iam_initial"
down_revision = None
branch_labels = None
depends_on = None

UUID = postgresql.UUID(as_uuid=True)
TZ = sa.DateTime(timezone=True)


def _audit_columns() -> list:
    return [
        sa.Column("id", UUID, primary_key=True),
        sa.Column("org_id", UUID, nullable=True, index=True),
        sa.Column("site_id", UUID, nullable=True, index=True),
        sa.Column("created_at", TZ, nullable=False),
        sa.Column("created_by", UUID, nullable=True),
        sa.Column("updated_at", TZ, nullable=False),
        sa.Column("deleted_at", TZ, nullable=True),
    ]


def upgrade() -> None:
    op.create_table(
        "iam_user",
        *_audit_columns(),
        sa.Column("login_name", sa.String(64), nullable=False),
        sa.Column("display_name", sa.String(128), nullable=False),
        sa.Column("mobile_enc", sa.String(512), nullable=False),
        sa.Column("mobile_mask", sa.String(20), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("password_hash", sa.String(256), nullable=True),
        sa.Column("token_version", sa.Integer, nullable=False),
        sa.Column("must_change_password", sa.Boolean, nullable=False),
        sa.Column("failed_login_count", sa.Integer, nullable=False),
        sa.Column("locked_until", TZ, nullable=True),
        sa.UniqueConstraint("org_id", "login_name", name="uq_iam_user_org_login"),
    )
    op.create_table(
        "iam_role",
        *_audit_columns(),
        sa.Column("code", sa.String(64), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("scope", sa.String(16), nullable=False),
        sa.Column("is_builtin", sa.Boolean, nullable=False),
        sa.UniqueConstraint("org_id", "code", name="uq_iam_role_org_code"),
    )
    op.create_table(
        "iam_role_permission",
        *_audit_columns(),
        sa.Column("role_id", UUID, sa.ForeignKey("iam_role.id"), nullable=False),
        sa.Column("permission", sa.String(64), nullable=False),
        sa.UniqueConstraint("role_id", "permission", name="uq_iam_role_permission"),
    )
    op.create_table(
        "iam_user_role",
        *_audit_columns(),
        sa.Column("user_id", UUID, sa.ForeignKey("iam_user.id"), nullable=False),
        sa.Column("role_id", UUID, sa.ForeignKey("iam_role.id"), nullable=False),
        sa.Column("grant_site_id", UUID, nullable=True),
        sa.UniqueConstraint("user_id", "role_id", "grant_site_id", name="uq_iam_user_role"),
    )
    op.create_table(
        "iam_activation_token",
        *_audit_columns(),
        sa.Column("user_id", UUID, sa.ForeignKey("iam_user.id"), nullable=False, index=True),
        sa.Column("purpose", sa.String(16), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("expires_at", TZ, nullable=False),
        sa.Column("consumed_at", TZ, nullable=True),
    )
    op.create_table(
        "iam_session",
        *_audit_columns(),
        sa.Column("user_id", UUID, sa.ForeignKey("iam_user.id"), nullable=False, index=True),
        sa.Column("device", sa.String(64), nullable=True),
        sa.Column("revoked_at", TZ, nullable=True),
        sa.Column("revoke_reason", sa.String(32), nullable=True),
    )
    op.create_table(
        "auth_event",
        *_audit_columns(),
        sa.Column("actor_id", UUID, nullable=True),
        sa.Column("actor_login", sa.String(64), nullable=True),
        sa.Column("target_user_id", UUID, nullable=True),
        sa.Column("action", sa.String(48), nullable=False),
        sa.Column("result", sa.String(16), nullable=False),
        sa.Column("reason", sa.Text, nullable=True),
        sa.Column("detail", sa.Text, nullable=True),
    )


def downgrade() -> None:
    for table in ("auth_event", "iam_session", "iam_activation_token", "iam_user_role",
                  "iam_role_permission", "iam_role", "iam_user"):
        op.drop_table(table)

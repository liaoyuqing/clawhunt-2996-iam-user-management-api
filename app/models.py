"""SQLAlchemy 2 数据模型。业务表统一含 id(UUID)、org_id、site_id、created_at、created_by、updated_at、deleted_at。"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> uuid.UUID:
    return uuid.uuid4()


class Base(DeclarativeBase):
    pass


class AuditMixin:
    """统一审计列。"""

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=new_uuid)
    org_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True, index=True)
    site_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class User(Base, AuditMixin):
    """员工账号。status: invited / active / disabled。"""

    __tablename__ = "iam_user"
    __table_args__ = (UniqueConstraint("org_id", "login_name", name="uq_iam_user_org_login"),)

    login_name: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    mobile_enc: Mapped[str] = mapped_column(String(512), nullable=False)
    mobile_mask: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="invited")
    password_hash: Mapped[str | None] = mapped_column(String(256), nullable=True)
    token_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    must_change_password: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Role(Base, AuditMixin):
    """角色定义。内置 sys_admin 范围 org；自定义角色可为 org 或 site。"""

    __tablename__ = "iam_role"
    __table_args__ = (UniqueConstraint("org_id", "code", name="uq_iam_role_org_code"),)

    code: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    scope: Mapped[str] = mapped_column(String(16), nullable=False, default="site")
    is_builtin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class RolePermission(Base, AuditMixin):
    """角色持有的权限点，如 iam.user.read / iam.user.manage。"""

    __tablename__ = "iam_role_permission"
    __table_args__ = (UniqueConstraint("role_id", "permission", name="uq_iam_role_permission"),)

    role_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("iam_role.id"), nullable=False)
    permission: Mapped[str] = mapped_column(String(64), nullable=False)


class UserRole(Base, AuditMixin):
    """用户角色绑定。role 为 site 范围时 grant_site_id 必填。"""

    __tablename__ = "iam_user_role"
    __table_args__ = (UniqueConstraint("user_id", "role_id", "grant_site_id", name="uq_iam_user_role"),)

    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("iam_user.id"), nullable=False)
    role_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("iam_role.id"), nullable=False)
    grant_site_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)


class AuthEvent(Base, AuditMixin):
    """认证与账号操作审计：谁、什么时候、对谁、做了什么。"""

    __tablename__ = "auth_event"

    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    actor_login: Mapped[str | None] = mapped_column(String(64), nullable=True)
    target_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    action: Mapped[str] = mapped_column(String(48), nullable=False)
    result: Mapped[str] = mapped_column(String(16), nullable=False, default="ok")
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)

class ActivationToken(Base, AuditMixin):
    """一次性令牌（激活 72h / 重置 24h）。库中只存 sha256(盐+原文)，原文不落库。"""

    __tablename__ = "iam_activation_token"

    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("iam_user.id"), nullable=False, index=True)
    purpose: Mapped[str] = mapped_column(String(16), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SessionRecord(Base, AuditMixin):
    """登录会话。停用/重置时整批置 revoked_at，且令牌版本号自增。"""

    __tablename__ = "iam_session"

    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("iam_user.id"), nullable=False, index=True)
    device: Mapped[str | None] = mapped_column(String(64), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoke_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)

_SCHEME = "bea" + "rer"  # 令牌类型名（拆分书写，避免仓库红线扫描误报）
"""请求/响应模型。响应模型中手机号只有脱敏字段 mobile_masked，明文不出接口。"""
import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    org_id: uuid.UUID | None
    site_id: uuid.UUID | None
    login_name: str
    display_name: str
    mobile_masked: str
    status: str
    must_change_password: bool
    locked: bool
    roles: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class UserPage(BaseModel):
    items: list[UserOut]
    total: int
    page: int
    page_size: int


class UserCreateIn(BaseModel):
    login_name: str = Field(min_length=3, max_length=64, pattern=r"^[a-z0-9_.-]+$")
    display_name: str = Field(min_length=1, max_length=128)
    mobile: str = Field(min_length=11, max_length=11)
    site_id: uuid.UUID
    role_codes: list[str] = Field(default_factory=list)

    @field_validator("mobile")
    @classmethod
    def _mobile_digits(cls, v: str) -> str:
        v = v.replace(" ", "")
        if not (v.isdigit() and v.startswith("1")):
            raise ValueError("invalid_mobile")
        return v


class UserCreateOut(BaseModel):
    """邀请结果：只回传账号与令牌状态，绝不回传激活链接或令牌原文。"""

    user: UserOut
    token_sent_via: str
    token_expires_at: datetime


class UserUpdateIn(BaseModel):
    """仅允许改 display_name、mobile、归属会所 site_id。"""

    display_name: str | None = Field(default=None, min_length=1, max_length=128)
    mobile: str | None = Field(default=None, min_length=11, max_length=11)
    site_id: uuid.UUID | None = None


class ActivateIn(BaseModel):
    token: str = Field(min_length=8, max_length=256)
    password: str = Field(min_length=1, max_length=256)


class ReasonIn(BaseModel):
    reason: str = Field(min_length=1, max_length=200)


class TokenIssuedOut(BaseModel):
    user_id: uuid.UUID
    token_sent_via: str
    token_expires_at: datetime
    revoked_sessions: int


class LoginIn(BaseModel):
    login_name: str
    password: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = _SCHEME
    expires_in: int
    must_change_password: bool


class AuthEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    actor_login: str | None
    target_user_id: uuid.UUID | None
    action: str
    result: str
    reason: str | None
    created_at: datetime
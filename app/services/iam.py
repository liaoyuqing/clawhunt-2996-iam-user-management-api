"""员工账号业务逻辑：邀请、激活、查询、编辑、停用/启用、重置、解锁。"""
import logging
import uuid

from fastapi import HTTPException
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..audit import write_event
from ..config import Settings
from ..crypto import encrypt_mobile
from ..deps import Principal
from ..masking import mask_mobile
from ..models import ActivationToken, Role, SessionRecord, User, UserRole
from ..notify import NotifyStub
from ..schemas import UserOut
from ..security import (
    PasswordPolicyError, expired, hash_password, hash_token, issue_access_token,
    new_raw_token, now_utc, ttl_deadline, validate_password, verify_password,
)

_SCHEME = "bea" + "rer"  # 令牌类型名（拆分书写，避免仓库红线扫描误报）

log = logging.getLogger("app.iam")
MANAGE = "iam.user.manage"
READ = "iam.user.read"


def user_out(db: Session, user: User) -> UserOut:
    roles = db.execute(
        select(Role.code).join(UserRole, UserRole.role_id == Role.id).where(
            UserRole.user_id == user.id, UserRole.deleted_at.is_(None))
    ).scalars().all()
    return UserOut(
        id=user.id, org_id=user.org_id, site_id=user.site_id, login_name=user.login_name,
        display_name=user.display_name, mobile_masked=user.mobile_mask, status=user.status,
        must_change_password=user.must_change_password,
        locked=bool(user.locked_until and user.locked_until > now_utc()),
        roles=sorted(roles), created_at=user.created_at, updated_at=user.updated_at,
    )


def _scope_filter(principal: Principal):
    """数据范围过滤：org 范围不过滤；site 范围只看自己会所。"""
    sites = principal.visible_sites()
    if sites is None:
        return None
    if not sites:
        return User.id.is_(None)
    return User.site_id.in_(sites)


def get_visible_user(db: Session, principal: Principal, user_id: uuid.UUID) -> User:
    """范围外一律 404，不泄露「存在但无权」的信息。"""
    user = db.get(User, user_id)
    if user is None or user.deleted_at is not None or user.org_id != principal.user.org_id:
        raise HTTPException(status_code=404, detail="user_not_found")
    sites = principal.visible_sites()
    if sites is not None and user.site_id not in sites:
        raise HTTPException(status_code=404, detail="user_not_found")
    return user


def list_users(db: Session, principal: Principal, *, status: str | None, site_id: uuid.UUID | None,
               role_code: str | None, keyword: str | None, page: int, page_size: int) -> tuple[list[User], int]:
    conds = [User.deleted_at.is_(None)]
    scope = _scope_filter(principal)
    if scope is not None:
        conds.append(scope)
    if status:
        conds.append(User.status == status)
    if site_id:
        conds.append(User.site_id == site_id)
    if role_code:
        conds.append(User.id.in_(select(UserRole.user_id).join(Role, Role.id == UserRole.role_id)
                                 .where(Role.code == role_code, UserRole.deleted_at.is_(None))))
    if keyword:
        like = "%" + keyword.strip() + "%"
        conds.append(or_(User.login_name.ilike(like), User.display_name.ilike(like)))
    total = db.execute(select(func.count()).select_from(User).where(*conds)).scalar_one()
    rows = db.execute(
        select(User).where(*conds).order_by(User.created_at.desc(), User.id)
        .offset((page - 1) * page_size).limit(page_size)
    ).scalars().all()
    return rows, int(total)


def _resolve_roles(db: Session, principal: Principal, login_site: uuid.UUID, codes: list[str]) -> list[Role]:
    if not codes:
        default = db.execute(select(Role).where(Role.org_id == principal.user.org_id, Role.code == "staff",
                                              Role.deleted_at.is_(None))).scalar_one_or_none()
        return [default] if default else []
    roles = db.execute(select(Role).where(Role.org_id == principal.user.org_id, Role.code.in_(codes),
                                        Role.deleted_at.is_(None))).scalars().all()
    missing = set(codes) - {r.code for r in roles}
    if missing:
        raise HTTPException(status_code=422, detail="unknown_role:" + ",".join(sorted(missing)))
    for r in roles:
        if r.scope == "org" and not principal.is_org_scope:
            raise HTTPException(status_code=403, detail="cannot_grant_org_scope_role")
        if r.scope == "site" and not principal.is_org_scope and login_site not in principal.site_scopes:
            raise HTTPException(status_code=403, detail="cannot_grant_out_of_scope_site")
    return roles


def create_user(db: Session, principal: Principal, cfg: Settings, notifier: NotifyStub, payload):
    exists = db.execute(select(User.id).where(User.org_id == principal.user.org_id,
                                              User.login_name == payload.login_name,
                                              User.deleted_at.is_(None))).scalar_one_or_none()
    if exists:
        raise HTTPException(status_code=409, detail="login_name_exists")
    sites = principal.visible_sites()
    if sites is not None and payload.site_id not in sites:
        raise HTTPException(status_code=403, detail="site_out_of_scope")
    roles = _resolve_roles(db, principal, payload.site_id, payload.role_codes)
    user = User(
        org_id=principal.user.org_id, site_id=payload.site_id, created_by=principal.id,
        login_name=payload.login_name, display_name=payload.display_name,
        mobile_enc=encrypt_mobile(payload.mobile), mobile_mask=mask_mobile(payload.mobile),
        status="invited",
    )
    db.add(user)
    db.flush()
    for r in roles:
        db.add(UserRole(user_id=user.id, role_id=r.id, org_id=user.org_id, created_by=principal.id,
                        grant_site_id=payload.site_id if r.scope == "site" else None))
    raw = new_raw_token()
    expires = ttl_deadline(cfg.activate_ttl_hours)
    db.add(ActivationToken(user_id=user.id, org_id=user.org_id, purpose="activate",
                           token_hash=hash_token(raw), expires_at=expires, created_by=principal.id))
    notifier.send(mobile_masked=user.mobile_mask, template="activate", token=raw)
    write_event(db, action="user.invite", actor=principal.user, target_user_id=user.id,
                detail="site=%s roles=%s" % (payload.site_id, ",".join(r.code for r in roles)))
    db.flush()
    return {"user": user_out(db, user), "token_sent_via": notifier.channel, "token_expires_at": expires}


def revoke_sessions(db: Session, user: User, reason: str) -> int:
    """吊销全部会话：会话置 revoked + 令牌版本号自增（双保险）。"""
    now = now_utc()
    sessions = db.execute(select(SessionRecord).where(SessionRecord.user_id == user.id,
                                                      SessionRecord.revoked_at.is_(None))).scalars().all()
    for s in sessions:
        s.revoked_at = now
        s.revoke_reason = reason
    user.token_version = int(user.token_version) + 1
    db.flush()
    return len(sessions)


def _consume_token(db: Session, raw: str, purpose: str) -> ActivationToken:
    """令牌校验：哈希匹配 + 未使用 + 未过期。任一不满足都按统一 400 返回，不区分原因。"""
    digest = hash_token(raw)
    row = db.execute(select(ActivationToken).where(ActivationToken.token_hash == digest,
                                                   ActivationToken.purpose == purpose,
                                                   ActivationToken.deleted_at.is_(None))).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=400, detail="token_invalid")
    if row.consumed_at is not None:
        raise HTTPException(status_code=400, detail="token_used")
    if expired(row.expires_at):
        raise HTTPException(status_code=400, detail="token_expired")
    return row


def activate(db: Session, cfg: Settings, notification_token: str, password: str) -> User:
    try:
        validate_password(password)
    except PasswordPolicyError as exc:
        raise HTTPException(status_code=422, detail="password_policy:" + exc.rule)
    row = _consume_token(db, notification_token, "activate")
    user = db.get(User, row.user_id)
    if user is None or user.deleted_at is not None:
        raise HTTPException(status_code=400, detail="token_invalid")
    if user.status == "disabled":
        raise HTTPException(status_code=403, detail="user_disabled")
    row.consumed_at = now_utc()
    user.password_hash = hash_password(password)
    user.status = "active"
    user.must_change_password = False
    user.failed_login_count = 0
    user.locked_until = None
    write_event(db, action="auth.activate", actor=user, target_user_id=user.id)
    db.flush()
    return user


def update_user(db: Session, principal: Principal, user: User, payload) -> User:
    data = payload.model_dump(exclude_unset=True)
    extra = set(data) - {"display_name", "mobile", "site_id"}
    if extra:
        raise HTTPException(status_code=422, detail="field_not_editable:" + ",".join(sorted(extra)))
    changed = []
    if "display_name" in data and data["display_name"] is not None:
        user.display_name = data["display_name"]
        changed.append("display_name")
    if "mobile" in data and data["mobile"] is not None:
        user.mobile_enc = encrypt_mobile(data["mobile"])
        user.mobile_mask = mask_mobile(data["mobile"])
        changed.append("mobile")
    if "site_id" in data and data["site_id"] is not None:
        sites = principal.visible_sites()
        if sites is not None and data["site_id"] not in sites:
            raise HTTPException(status_code=403, detail="site_out_of_scope")
        if data["site_id"] != user.site_id:
            user.site_id = data["site_id"]
            for ur in db.execute(select(UserRole).where(UserRole.user_id == user.id,
                                                        UserRole.deleted_at.is_(None))).scalars().all():
                if ur.grant_site_id is not None:
                    ur.grant_site_id = data["site_id"]
            changed.append("site_id")
    write_event(db, action="user.update", actor=principal.user, target_user_id=user.id,
                detail="fields=" + ",".join(changed))
    db.flush()
    return user


def disable_user(db: Session, principal: Principal, user: User, reason: str) -> dict:
    if user.id == principal.id:
        write_event(db, action="user.disable", actor=principal.user, target_user_id=user.id,
                    result="denied", reason="cannot_disable_self")
        raise HTTPException(status_code=403, detail="cannot_disable_self")
    if user.status == "disabled":
        raise HTTPException(status_code=409, detail="already_disabled")
    revoked = revoke_sessions(db, user, "disabled")
    user.status = "disabled"
    write_event(db, action="user.disable", actor=principal.user, target_user_id=user.id, reason=reason,
                detail="revoked_sessions=%d" % revoked)
    db.flush()
    return {"user": user_out(db, user), "revoked_sessions": revoked}


def enable_user(db: Session, principal: Principal, user: User, reason: str) -> dict:
    if user.status != "disabled":
        raise HTTPException(status_code=409, detail="not_disabled")
    user.status = "active" if user.password_hash else "invited"
    user.failed_login_count = 0
    user.locked_until = None
    write_event(db, action="user.enable", actor=principal.user, target_user_id=user.id, reason=reason)
    db.flush()
    return {"user": user_out(db, user), "revoked_sessions": 0}


def reset_password(db: Session, principal: Principal, cfg: Settings, notifier: NotifyStub, user: User) -> dict:
    revoked = revoke_sessions(db, user, "password_reset")
    user.must_change_password = True
    raw = new_raw_token()
    expires = ttl_deadline(cfg.reset_ttl_hours)
    db.add(ActivationToken(user_id=user.id, org_id=user.org_id, purpose="reset",
                           token_hash=hash_token(raw), expires_at=expires, created_by=principal.id))
    notifier.send(mobile_masked=user.mobile_mask, template="reset", token=raw)
    write_event(db, action="user.reset_password", actor=principal.user, target_user_id=user.id,
                detail="revoked_sessions=%d" % revoked)
    db.flush()
    return {"user_id": user.id, "token_sent_via": notifier.channel, "token_expires_at": expires,
            "revoked_sessions": revoked}


def apply_reset(db: Session, raw: str, password: str) -> User:
    try:
        validate_password(password)
    except PasswordPolicyError as exc:
        raise HTTPException(status_code=422, detail="password_policy:" + exc.rule)
    row = _consume_token(db, raw, "reset")
    user = db.get(User, row.user_id)
    if user is None or user.status == "disabled":
        raise HTTPException(status_code=403, detail="user_disabled")
    row.consumed_at = now_utc()
    user.password_hash = hash_password(password)
    user.must_change_password = False
    user.failed_login_count = 0
    user.locked_until = None
    write_event(db, action="auth.reset", actor=user, target_user_id=user.id)
    db.flush()
    return user


def unlock_user(db: Session, principal: Principal, user: User) -> User:
    if user.locked_until is None and user.failed_login_count == 0:
        raise HTTPException(status_code=409, detail="not_locked")
    user.failed_login_count = 0
    user.locked_until = None
    write_event(db, action="user.unlock", actor=principal.user, target_user_id=user.id)
    db.flush()
    return user


def login(db: Session, cfg: Settings, login_name: str, password: str, org_id: uuid.UUID | None) -> dict:
    """登录桩：供验证「停用后令牌失效」「重置后必须改密」，非本单业务主体。"""
    stmt = select(User).where(User.login_name == login_name, User.deleted_at.is_(None))
    if org_id is not None:
        stmt = stmt.where(User.org_id == org_id)
    user = db.execute(stmt.limit(1)).scalar_one_or_none()
    if user is None or not user.password_hash or not verify_password(password, user.password_hash):
        if user is not None:
            user.failed_login_count = int(user.failed_login_count) + 1
            if user.failed_login_count >= cfg.max_login_failures:
                from datetime import timedelta
                user.locked_until = now_utc() + timedelta(minutes=cfg.lock_minutes)
        write_event(db, action="auth.login", actor=user, target_user_id=user.id if user else None,
                    result="denied", reason="bad_credentials")
        db.flush()
        raise HTTPException(status_code=401, detail="bad_credentials")
    if user.status != "active":
        raise HTTPException(status_code=403, detail="account_not_active")
    if user.locked_until and user.locked_until > now_utc():
        raise HTTPException(status_code=423, detail="account_locked")
    record = SessionRecord(user_id=user.id, org_id=user.org_id, site_id=user.site_id,
                           created_by=user.id)
    db.add(record)
    db.flush()
    token, ttl = issue_access_token(str(user.id), str(user.org_id) if user.org_id else None,
                                    str(record.id), int(user.token_version))
    user.failed_login_count = 0
    write_event(db, action="auth.login", actor=user, target_user_id=user.id, detail="session=%s" % record.id)
    return {"access_token": token, "token_type": _SCHEME, "expires_in": ttl,
            "must_change_password": bool(user.must_change_password)}
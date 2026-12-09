"""auth_events 写入与当前身份登录快照。"""
import uuid

from sqlalchemy.orm import Session

from .models import AuthEvent


def write_event(db: Session, *, action: str, actor=None, target_user_id=None, result: str = "ok", reason: str | None = None, detail: str | None = None, org_id=None, site_id=None) -> AuthEvent:
    ev = AuthEvent(
        action=action,
        result=result,
        reason=reason,
        detail=detail,
        org_id=org_id if org_id is not None else (actor.org_id if actor is not None else None),
        site_id=site_id if site_id is not None else (actor.site_id if actor is not None else None),
        created_by=actor.id if actor is not None else None,
        actor_id=actor.id if actor is not None else None,
        actor_login=actor.login_name if actor is not None else None,
        target_user_id=target_user_id if target_user_id is not None else (actor.id if actor is not None else None),
    )
    db.add(ev)
    return ev


def as_uuid(value) -> uuid.UUID | None:
    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        return value
    return uuid.UUID(str(value))

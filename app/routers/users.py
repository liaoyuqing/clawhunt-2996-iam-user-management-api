"""员工管理接口：读取需 iam.user.read，写入需 iam.user.manage。"""
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from ..config import Settings
from ..database import get_db
from ..deps import Principal, require_permission
from ..notify import NotifyStub
from ..schemas import (
    ReasonIn, TokenIssuedOut, UserCreateIn, UserCreateOut, UserOut, UserPage, UserUpdateIn,
)
from ..services import iam

router = APIRouter(prefix="/api/iam/users", tags=["iam-users"])
READ = "iam.user.read"
MANAGE = "iam.user.manage"


def _settings(request: Request) -> Settings:
    return request.app.state.settings


def _notifier(request: Request) -> NotifyStub:
    return request.app.state.notifier


@router.get("", response_model=UserPage)
def list_users(
    status: str | None = Query(default=None, pattern="^(invited|active|disabled)$"),
    site_id: uuid.UUID | None = None,
    role_code: str | None = None,
    q: str | None = Query(default=None, max_length=64),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_permission(READ)),
) -> UserPage:
    rows, total = iam.list_users(db, principal, status=status, site_id=site_id, role_code=role_code,
                                 keyword=q, page=page, page_size=page_size)
    return UserPage(items=[iam.user_out(db, u) for u in rows], total=total, page=page, page_size=page_size)


@router.get("/{user_id}", response_model=UserOut)
def get_user(user_id: uuid.UUID, db: Session = Depends(get_db),
             principal: Principal = Depends(require_permission(READ))) -> UserOut:
    return iam.user_out(db, iam.get_visible_user(db, principal, user_id))


@router.post("", response_model=UserCreateOut, status_code=201)
def create_user(payload: UserCreateIn, request: Request, db: Session = Depends(get_db),
                principal: Principal = Depends(require_permission(MANAGE))) -> UserCreateOut:
    result = iam.create_user(db, principal, _settings(request), _notifier(request), payload)
    return UserCreateOut(**result)


@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: uuid.UUID, payload: UserUpdateIn, db: Session = Depends(get_db),
                principal: Principal = Depends(require_permission(MANAGE))) -> UserOut:
    user = iam.get_visible_user(db, principal, user_id)
    return iam.user_out(db, iam.update_user(db, principal, user, payload))


@router.post("/{user_id}/disable", response_model=dict)
def disable_user(user_id: uuid.UUID, payload: ReasonIn, db: Session = Depends(get_db),
                 principal: Principal = Depends(require_permission(MANAGE))) -> dict:
    user = iam.get_visible_user(db, principal, user_id)
    return iam.disable_user(db, principal, user, payload.reason)


@router.post("/{user_id}/enable", response_model=dict)
def enable_user(user_id: uuid.UUID, payload: ReasonIn, db: Session = Depends(get_db),
                principal: Principal = Depends(require_permission(MANAGE))) -> dict:
    user = iam.get_visible_user(db, principal, user_id)
    return iam.enable_user(db, principal, user, payload.reason)


@router.post("/{user_id}/reset-password", response_model=TokenIssuedOut)
def reset_password(user_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                   principal: Principal = Depends(require_permission(MANAGE))) -> TokenIssuedOut:
    user = iam.get_visible_user(db, principal, user_id)
    return TokenIssuedOut(**iam.reset_password(db, principal, _settings(request), _notifier(request), user))


@router.post("/{user_id}/unlock", response_model=UserOut)
def unlock_user(user_id: uuid.UUID, db: Session = Depends(get_db),
                principal: Principal = Depends(require_permission(MANAGE))) -> UserOut:
    user = iam.get_visible_user(db, principal, user_id)
    return iam.user_out(db, iam.unlock_user(db, principal, user))

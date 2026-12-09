"""认证接口：激活、登录、重置密码确认。"""
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from ..database import get_db
from ..schemas import ActivateIn, LoginIn, TokenOut, UserOut
from ..services import iam

router = APIRouter(prefix="/api/iam/auth", tags=["iam-auth"])


@router.post("/activate", response_model=UserOut)
def activate(payload: ActivateIn, request: Request, db: Session = Depends(get_db)) -> UserOut:
    """激活：校验密码策略、消费一次性令牌、状态 invited -> active。"""
    user = iam.activate(db, request.app.state.settings, payload.token, payload.password)
    return iam.user_out(db, user)


@router.post("/reset-password/confirm", response_model=UserOut)
def confirm_reset(payload: ActivateIn, db: Session = Depends(get_db)) -> UserOut:
    """重置令牌确认：设置新口令，清除「下次登录必须改密」标记。"""
    user = iam.apply_reset(db, payload.token, payload.password)
    return iam.user_out(db, user)


@router.post("/login", response_model=TokenOut)
def login(payload: LoginIn, request: Request, db: Session = Depends(get_db)) -> TokenOut:
    return TokenOut(**iam.login(db, request.app.state.settings, payload.login_name, payload.password,
                               request.app.state.login_org_id))

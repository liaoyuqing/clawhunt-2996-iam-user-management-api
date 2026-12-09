"""FastAPI 应用入口。运行：uvicorn app.main:app（配置全部来自环境变量）。"""
import logging

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .config import settings
from .notify import NotifyStub
from .routers import auth, users

logging.basicConfig(level=logging.INFO)


def create_app(*, app_settings=None, notifier: NotifyStub | None = None, login_org_id=None) -> FastAPI:
    cfg = app_settings or settings
    application = FastAPI(
        title="会员空间平台 · 员工账号管理接口",
        version="1.0.0",
        description="S2-IAM-019：邀请激活、编辑、停用与重置密码。所有写操作写 auth_events。",
    )
    application.state.settings = cfg
    application.state.notifier = notifier or NotifyStub(cfg)
    application.state.login_org_id = login_org_id
    application.include_router(users.router)
    application.include_router(auth.router)

    @application.exception_handler(Exception)
    async def _unhandled(_request: Request, exc: Exception):  # pragma: no cover - 兜底
        logging.getLogger("app").exception("unhandled error")
        return JSONResponse(status_code=500, content={"detail": "internal_error"})

    @application.get("/api/health", tags=["ops"])
    def health() -> dict:
        return {"status": "ok", "env": cfg.app_env}

    return application


app = create_app()

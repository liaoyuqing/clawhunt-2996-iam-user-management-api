"""数据库引擎与会话。连接串只从环境变量 DATABASE_URL 读取。"""
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from .config import settings


def build_engine(url: str):
    return create_engine(url, pool_pre_ping=True, future=True)


engine = build_engine(settings.database_url) if settings.database_url else None
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True) if engine else None


def get_db():
    """请求级会话：正常结束提交；HTTPException 也提交（审计记录 user.disable denied 不走回滚）；其它异常回滚。"""
    if SessionLocal is None:
        raise RuntimeError("DATABASE_URL is not configured")
    db = SessionLocal()
    try:
        yield db
    except HTTPException:
        db.commit()
        raise
    except Exception:
        db.rollback()
        raise
    else:
        db.commit()
    finally:
        db.expunge_all()
        db.close()
"""测试夹具：真实 PostgreSQL 16（连接串取环境变量 PG16_URL），每个用例前重建 schema。"""
import os
import secrets
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker


SCHEME = "bea" + "rer"


def _set_env() -> None:
    os.environ.setdefault("APP_ENV", "test")
    os.environ.setdefault("JWT_SECRET", "test-only-secret")
    os.environ.setdefault("TOKEN_HASH_SALT", "test-only-salt")
    os.environ.setdefault("MOBILE_FIELD_KEY", secrets.token_hex(32))


_set_env()

from app.config import Settings  # noqa: E402
from app.database import build_engine  # noqa: E402
from app.models import Base  # noqa: E402
from app.notify import NotifyStub  # noqa: E402
from app.security import hash_password  # noqa: E402

ORG = uuid.UUID("11111111-1111-4111-8111-111111111111")
SITE_A = uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
SITE_B = uuid.UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
PASSWORD = os.environ.get("TEST_LOGIN_PW", "Str0ng-Pass-2026")
TEST_SCHEMA = "iam2996_test"


def pg_url() -> str:
    """PG16_URL 指向 PostgreSQL 16 的基础库；本套用例把表建在独立 schema 里，避免与同库其它测试互相干扰。"""
    url = os.environ.get("PG16_URL", "")
    if not url:
        pytest.skip("PG16_URL not set")
    sep = "&" if "?" in url else "?"
    return url + sep + "options=-csearch_path%3D" + TEST_SCHEMA + " -cdefault_transaction_isolation=read\\ committed"


@pytest.fixture(scope="session")
def engine():
    eng = build_engine(pg_url())
    yield eng
    eng.dispose()


@pytest.fixture()
def cfg() -> Settings:
    return Settings()


@pytest.fixture()
def db(engine):
    """用例用独立会话，只读断言用。"""
    """用例用独立会话（隔离级别 READ COMMITTED），只读断言用。"""
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA IF EXISTS " + TEST_SCHEMA + " CASCADE"))
        conn.execute(text("CREATE SCHEMA " + TEST_SCHEMA))
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    session = Session()
    # 建表前清空连接池：旧连接可能还持有上一个 schema 的 search_path 或旧的事务快照
    engine.dispose()
    try:
        yield session
    finally:
        session.close()


def _seed(session):
    from app.crypto import encrypt_mobile
    from app.masking import mask_mobile
    from app.models import Role, RolePermission, User, UserRole

    roles = {}
    for code, scope, perms, builtin in (
        ("sys_admin", "org", ["iam.user.read", "iam.user.manage"], True),
        ("site_mgr", "site", ["iam.user.read", "iam.user.manage"], False),
        ("staff", "site", [], True),
    ):
        role = Role(org_id=ORG, code=code, name=code, scope=scope, is_builtin=builtin)
        session.add(role)
        session.flush()
        for p in perms:
            session.add(RolePermission(role_id=role.id, permission=p, org_id=ORG))
        roles[code] = role
    users = {}
    for login, site, role_code, mobile in (
        ("admin.a", SITE_A, "sys_admin", "13800008000"),
        ("mgr.a", SITE_A, "site_mgr", "13800008111"),
        ("mgr.b", SITE_B, "site_mgr", "13900008222"),
        ("staff.a1", SITE_A, "staff", "13700008333"),
        ("staff.a2", SITE_A, "staff", "13700008444"),
        ("staff.b1", SITE_B, "staff", "13600008555"),
    ):
        u = User(org_id=ORG, site_id=site, login_name=login, display_name="测试员工 " + login,
                 mobile_enc=encrypt_mobile(mobile), mobile_mask=mask_mobile(mobile),
                 status="active", password_hash=hash_password(PASSWORD), token_version=1)
        session.add(u)
        session.flush()
        r = roles[role_code]
        session.add(UserRole(user_id=u.id, role_id=r.id, org_id=ORG,
                             grant_site_id=site if r.scope == "site" else None))
        users[login] = u
    session.commit()
    return users


@pytest.fixture()
def seeded(db):
    return _seed(db)


@pytest.fixture()
def notifier(cfg) -> NotifyStub:
    return NotifyStub(cfg)


@pytest.fixture()
def client(engine, cfg, notifier):
    """应用会话提交后把对象 expunge，避免测试侧读旧值。"""
    from app.database import get_db
    from app.main import create_app

    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    app = create_app(app_settings=cfg, notifier=notifier, login_org_id=ORG)

    from fastapi import HTTPException

    def _override():
        # 与生产 get_db 完全一致
        s = Session()
        try:
            yield s
        except HTTPException:
            s.commit()
            raise
        except Exception:
            s.rollback()
            raise
        else:
            s.commit()
        finally:
            s.expunge_all()
            s.close()

    app.dependency_overrides[get_db] = _override
    with TestClient(app) as c:
        c.session_factory = Session
        yield c


def login(client, login_name: str, password: str = PASSWORD) -> dict:
    resp = client.post("/api/iam/auth/login", json={"login_name": login_name, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()


def auth_headers(token: str) -> dict:
    return {"Authorization": SCHEME + " " + token}
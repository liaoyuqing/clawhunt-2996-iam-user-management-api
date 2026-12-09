"""演示数据脚本：一个组织、两个会所、三个内置/自定义角色、6 个虚构员工。

用法：DATABASE_URL=... python scripts/seed_demo.py（只用虚构数据）
"""
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from app.crypto import encrypt_mobile  # noqa: E402
from app.database import build_engine  # noqa: E402
from app.masking import mask_mobile  # noqa: E402
from app.models import Role, RolePermission, User, UserRole  # noqa: E402
from app.security import hash_password  # noqa: E402

ORG = uuid.UUID("11111111-1111-4111-8111-111111111111")
SITE_A = uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
SITE_B = uuid.UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
DEMO_PASSWORD = "Demo-Str0ng-2026"


def main() -> None:
    url = os.environ.get("DATABASE_URL") or os.environ.get("PG16_URL")
    if not url:
        raise SystemExit("DATABASE_URL must be set")
    Session = sessionmaker(bind=build_engine(url), expire_on_commit=False)
    db = Session()
    roles = {}
    for code, scope, perms in (
        ("sys_admin", "org", ["iam.user.read", "iam.user.manage"]),
        ("site_mgr", "site", ["iam.user.read", "iam.user.manage"]),
        ("staff", "site", []),
    ):
        role = db.execute(select(Role).where(Role.org_id == ORG, Role.code == code)).scalar_one_or_none()
        if role is None:
            role = Role(org_id=ORG, code=code, name=code, scope=scope, is_builtin=True)
            db.add(role)
            db.flush()
            for p in perms:
                db.add(RolePermission(role_id=role.id, permission=p, org_id=ORG))
        roles[code] = role
    for login, site, role_code, mobile in (
        ("admin.a", SITE_A, "sys_admin", "13800008000"),
        ("mgr.a", SITE_A, "site_mgr", "13800008111"),
        ("mgr.b", SITE_B, "site_mgr", "13900008222"),
        ("staff.a1", SITE_A, "staff", "13700008333"),
        ("staff.a2", SITE_A, "staff", "13700008444"),
        ("staff.b1", SITE_B, "staff", "13600008555"),
    ):
        if db.execute(select(User).where(User.org_id == ORG, User.login_name == login)).scalar_one_or_none():
            continue
        user = User(org_id=ORG, site_id=site, login_name=login, display_name="测试员工 " + login,
                    mobile_enc=encrypt_mobile(mobile), mobile_mask=mask_mobile(mobile),
                    status="active", password_hash=hash_password(DEMO_PASSWORD), token_version=1)
        db.add(user)
        db.flush()
        r = roles[role_code]
        db.add(UserRole(user_id=user.id, role_id=r.id, org_id=ORG,
                        grant_site_id=site if r.scope == "site" else None))
    db.commit()
    print("seed done: roles=3 users=6")


if __name__ == "__main__":
    main()

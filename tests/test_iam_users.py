"""S2-IAM-019 验收用例：AC1 数据范围、AC2 激活令牌、AC3 停用与令牌失效、AC4 手机号脱敏。"""
import hashlib
import uuid
from datetime import timedelta

from sqlalchemy import select, text

from app.models import ActivationToken, AuthEvent, SessionRecord, User
from app.security import hash_token, now_utc
from tests.conftest import PASSWORD, SITE_A, SITE_B, auth_headers, login


def _stored_token(db, token: str):
    return db.execute(select(ActivationToken).where(ActivationToken.token_hash == hash_token(token))).scalar_one()


# ---------------------------------------------------------------- AC1
def test_ac1_site_scope_get_other_site_user_returns_404(client, seeded):
    token = login(client, "mgr.a")["access_token"]
    other = seeded["staff.b1"].id
    resp = client.get("/api/iam/users/%s" % other, headers=auth_headers(token))
    assert resp.status_code == 404, resp.text
    assert resp.json()["detail"] == "user_not_found"
    # 同会所员工仍可读，证明不是整体拒绝
    same = client.get("/api/iam/users/%s" % seeded["staff.a1"].id, headers=auth_headers(token))
    assert same.status_code == 200, same.text


def test_ac1_site_scope_list_excludes_other_site_users(client, seeded):
    token = login(client, "mgr.a")["access_token"]
    resp = client.get("/api/iam/users", params={"page_size": 100}, headers=auth_headers(token))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    logins = {i["login_name"] for i in body["items"]}
    assert "staff.b1" not in logins and "mgr.b" not in logins
    assert logins == {"admin.a", "mgr.a", "staff.a1", "staff.a2"}
    assert body["total"] == 4
    # 显式按其他会所筛选也不泄露
    resp2 = client.get("/api/iam/users", params={"site_id": str(SITE_B)}, headers=auth_headers(token))
    assert resp2.status_code == 200 and resp2.json()["total"] == 0


def test_ac1_org_scope_admin_sees_all_sites(client, seeded):
    token = login(client, "admin.a")["access_token"]
    resp = client.get("/api/iam/users", params={"page_size": 100}, headers=auth_headers(token))
    assert resp.status_code == 200
    assert resp.json()["total"] == 6


def test_ac1_permission_required_for_manager_without_permission(client, seeded, db):
    from app.models import UserRole
    ur = db.execute(select(UserRole).join(User, User.id == UserRole.user_id)
                    .where(User.login_name == "mgr.a")).scalars().all()
    for row in ur:
        row.deleted_at = now_utc()
    db.commit()
    token = login(client, "mgr.a")["access_token"]
    resp = client.get("/api/iam/users", headers=auth_headers(token))
    assert resp.status_code == 403
    assert resp.json()["detail"] == "permission_denied"


def test_ac1_list_filters_and_paging(client, seeded):
    token = login(client, "admin.a")["access_token"]
    h = auth_headers(token)
    assert client.get("/api/iam/users", params={"role_code": "staff"}, headers=h).json()["total"] == 3
    assert client.get("/api/iam/users", params={"site_id": str(SITE_A)}, headers=h).json()["total"] == 4
    assert client.get("/api/iam/users", params={"q": "staff"}, headers=h).json()["total"] == 3
    assert client.get("/api/iam/users", params={"q": "员工 staff.b1"}, headers=h).json()["total"] == 1
    page = client.get("/api/iam/users", params={"page": 2, "page_size": 4}, headers=h).json()
    assert page["page"] == 2 and len(page["items"]) == 2 and page["total"] == 6
    too_big = client.get("/api/iam/users", params={"page_size": 101}, headers=h)
    assert too_big.status_code == 422


# ---------------------------------------------------------------- AC2
def test_ac2_activate_token_single_use(client, notifier, seeded, db):
    admin = login(client, "admin.a")["access_token"]
    created = client.post("/api/iam/users", headers=auth_headers(admin), json={
        "login_name": "new.staff01", "display_name": "新员工甲", "mobile": "13512345678",
        "site_id": str(SITE_A), "role_codes": ["staff"]})
    assert created.status_code == 201, created.text
    raw = notifier.sent[-1].get("token")
    assert raw
    first = client.post("/api/iam/auth/activate", json={"token": raw, "password": "New-Str0ng-2026"})
    assert first.status_code == 200, first.text
    assert first.json()["status"] == "active"
    second = client.post("/api/iam/auth/activate", json={"token": raw, "password": "New-Str0ng-2026"})
    assert second.status_code == 400
    assert second.json()["detail"] == "token_used"
    row = _stored_token(db, raw)
    assert row.consumed_at is not None


def test_ac2_activate_token_expired_after_72h(client, notifier, seeded, db):
    admin = login(client, "admin.a")["access_token"]
    client.post("/api/iam/users", headers=auth_headers(admin), json={
        "login_name": "new.staff02", "display_name": "新员工乙", "mobile": "13512345679",
        "site_id": str(SITE_A)})
    raw = notifier.sent[-1]["token"]
    row = _stored_token(db, raw)
    # 下发时即 72 小时有效期
    assert timedelta(hours=71, minutes=59) <= (row.expires_at - now_utc()) <= timedelta(hours=72)
    row.expires_at = now_utc() - timedelta(seconds=1)
    db.commit()
    resp = client.post("/api/iam/auth/activate", json={"token": raw, "password": "New-Str0ng-2026"})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "token_expired"


def test_ac2_token_stored_as_hash_only(client, notifier, seeded, db):
    admin = login(client, "admin.a")["access_token"]
    resp = client.post("/api/iam/users", headers=auth_headers(admin), json={
        "login_name": "new.staff03", "display_name": "新员工丙", "mobile": "13512345670",
        "site_id": str(SITE_A)})
    raw = notifier.sent[-1]["token"]
    assert raw not in resp.text
    assert "?token=" not in resp.text
    dump = db.execute(text("SELECT token_hash FROM iam_activation_token")).scalars().all()
    assert raw not in dump
    assert hashlib.sha256(("test-only-salt" + raw).encode()).hexdigest() in dump
    assert len(dump[0]) == 64


def test_ac2_activate_enforces_password_policy(client, notifier, seeded):
    admin = login(client, "admin.a")["access_token"]
    client.post("/api/iam/users", headers=auth_headers(admin), json={
        "login_name": "new.staff04", "display_name": "新员工丁", "mobile": "13512345671",
        "site_id": str(SITE_A)})
    raw = notifier.sent[-1]["token"]
    weak = client.post("/api/iam/auth/activate", json={"token": raw, "password": "short1"})
    assert weak.status_code == 422 and weak.json()["detail"] == "password_policy:min_length"
    nodigit = client.post("/api/iam/auth/activate", json={"token": raw, "password": "NoDigits-Here!"})
    assert nodigit.status_code == 422 and nodigit.json()["detail"] == "password_policy:need_digit"
    # 策略失败不消费令牌
    ok = client.post("/api/iam/auth/activate", json={"token": raw, "password": "Good-Pass-2026"})
    assert ok.status_code == 200


def test_ac2_reset_token_24h_single_use(client, notifier, seeded, db):
    admin = login(client, "admin.a")["access_token"]
    target = seeded["staff.a1"].id
    resp = client.post("/api/iam/users/%s/reset-password" % target, headers=auth_headers(admin))
    assert resp.status_code == 200, resp.text
    raw = notifier.sent[-1]["token"]
    assert raw not in resp.text
    row = db.execute(select(ActivationToken).where(ActivationToken.purpose == "reset")).scalars().one()
    assert timedelta(hours=23, minutes=59) <= (row.expires_at - now_utc()) <= timedelta(hours=24)
    first = client.post("/api/iam/auth/reset-password/confirm", json={"token": raw, "password": "Reset-Pass-2026"})
    assert first.status_code == 200
    again = client.post("/api/iam/auth/reset-password/confirm", json={"token": raw, "password": "Reset-Pass-2026"})
    assert again.status_code == 400


# ---------------------------------------------------------------- AC3
def test_ac3_disable_self_returns_403(client, seeded, db):
    token = login(client, "admin.a")["access_token"]
    me = seeded["admin.a"].id
    resp = client.post("/api/iam/users/%s/disable" % me, json={"reason": "误操作自查"}, headers=auth_headers(token))
    assert resp.status_code == 403
    assert resp.json()["detail"] == "cannot_disable_self"
    db.expire_all()
    ev = db.execute(select(AuthEvent).where(AuthEvent.action == "user.disable",
                                           AuthEvent.result == "denied")).scalars().all()
    assert len(ev) == 1 and ev[0].actor_login == "admin.a"
    still = client.get("/api/iam/users", headers=auth_headers(token))
    assert still.status_code == 200


def test_ac3_disable_others_revokes_token_immediately(client, seeded, db):
    admin = login(client, "admin.a")["access_token"]
    victim = login(client, "staff.a1")["access_token"]
    victim2 = login(client, "staff.a1")["access_token"]
    before = client.get("/api/iam/users", headers=auth_headers(victim))
    assert before.status_code == 403  # staff 无 iam.user.read，但令牌本身有效
    before_body = client.get("/api/iam/users", headers=auth_headers(victim))
    assert before_body.json()["detail"] == "permission_denied"
    resp = client.post("/api/iam/users/%s/disable" % seeded["staff.a1"].id,
                       json={"reason": "离职交接中"}, headers=auth_headers(admin))
    assert resp.status_code == 200, resp.text
    assert resp.json()["revoked_sessions"] == 2
    assert resp.json()["user"]["status"] == "disabled"
    after = client.get("/api/iam/users/%s" % seeded["staff.a1"].id, headers=auth_headers(victim))
    assert after.status_code == 401, after.text
    assert after.json()["detail"] in {"account_inactive", "session_revoked"}
    after2 = client.get("/api/iam/users/%s" % seeded["staff.a1"].id, headers=auth_headers(victim2))
    assert after2.status_code == 401
    db.expire_all()
    sessions = db.execute(select(SessionRecord).where(SessionRecord.user_id == seeded["staff.a1"].id)).scalars().all()
    assert len(sessions) == 2 and all(s.revoked_at is not None for s in sessions)
    assert db.get(User, seeded["staff.a1"].id).token_version == 2


def test_ac3_disabled_user_cannot_login_again(client, seeded):
    admin = login(client, "admin.a")["access_token"]
    client.post("/api/iam/users/%s/disable" % seeded["staff.a2"].id, json={"reason": "停用"},
                headers=auth_headers(admin))
    resp = client.post("/api/iam/auth/login", json={"login_name": "staff.a2", "password": PASSWORD})
    assert resp.status_code == 403 and resp.json()["detail"] == "account_not_active"
    client.post("/api/iam/users/%s/enable" % seeded["staff.a2"].id, json={"reason": "复职"},
                headers=auth_headers(admin))
    again = client.post("/api/iam/auth/login", json={"login_name": "staff.a2", "password": PASSWORD})
    assert again.status_code == 200


def test_ac3_reset_password_revokes_sessions_and_flags_change(client, seeded, notifier):
    admin = login(client, "admin.a")["access_token"]
    old = login(client, "staff.a2")["access_token"]
    resp = client.post("/api/iam/users/%s/reset-password" % seeded["staff.a2"].id, headers=auth_headers(admin))
    assert resp.status_code == 200 and resp.json()["revoked_sessions"] == 1
    stale = client.get("/api/iam/users", headers=auth_headers(old))
    assert stale.status_code == 401
    relogin = client.post("/api/iam/auth/login", json={"login_name": "staff.a2", "password": PASSWORD})
    assert relogin.status_code == 200 and relogin.json()["must_change_password"] is True
    raw = notifier.sent[-1]["token"]
    done = client.post("/api/iam/auth/reset-password/confirm", json={"token": raw, "password": "Brand-New-2026"})
    assert done.status_code == 200
    final = client.post("/api/iam/auth/login", json={"login_name": "staff.a2", "password": "Brand-New-2026"})
    assert final.json()["must_change_password"] is False


def test_ac3_unlock_endpoint(client, seeded, db):
    admin = login(client, "admin.a")["access_token"]
    for _ in range(5):
        client.post("/api/iam/auth/login", json={"login_name": "staff.a2", "password": "Wrong-Pass-1"})
    locked = client.post("/api/iam/auth/login", json={"login_name": "staff.a2", "password": PASSWORD})
    assert locked.status_code == 423
    unlocked = client.post("/api/iam/users/%s/unlock" % seeded["staff.a2"].id, headers=auth_headers(admin))
    assert unlocked.status_code == 200 and unlocked.json()["locked"] is False
    ok = client.post("/api/iam/auth/login", json={"login_name": "staff.a2", "password": PASSWORD})
    assert ok.status_code == 200


# ---------------------------------------------------------------- AC4
def test_ac4_list_and_detail_mask_mobile(client, seeded):
    token = login(client, "admin.a")["access_token"]
    h = auth_headers(token)
    body = client.get("/api/iam/users", params={"page_size": 100}, headers=h).json()
    for item in body["items"]:
        assert item["mobile_masked"].count("*") == 4, item
        assert len(item["mobile_masked"]) == 11
        assert "mobile" not in item
    plain_set = {"13800008000", "13800008111", "13900008222", "13700008333", "13700008444", "13600008555"}
    assert not (plain_set & set(client.get("/api/iam/users", params={"page_size": 100}, headers=h).text.split('"')))
    detail = client.get("/api/iam/users/%s" % seeded["staff.a1"].id, headers=h).json()
    assert detail["mobile_masked"] == "137****8333"
    assert "13700008333" not in str(detail)


def test_ac4_update_mobile_returns_masked(client, seeded, db):
    token = login(client, "admin.a")["access_token"]
    resp = client.patch("/api/iam/users/%s" % seeded["staff.a1"].id,
                        json={"display_name": "员工一组甲", "mobile": "13599990000"},
                        headers=auth_headers(token))
    assert resp.status_code == 200, resp.text
    assert resp.json()["mobile_masked"] == "135****0000"
    assert "13599990000" not in resp.text
    db.expire_all()
    row = db.execute(text("SELECT mobile_enc, mobile_mask FROM iam_user WHERE id = :i"),
                     {"i": str(seeded["staff.a1"].id)}).one()
    assert "13599990000" not in row.mobile_enc and row.mobile_mask == "135****0000"


def test_openapi_and_events(client, seeded, db):
    spec = client.get("/openapi.json").json()
    for path in ("/api/iam/users", "/api/iam/users/{user_id}", "/api/iam/users/{user_id}/disable",
                 "/api/iam/users/{user_id}/reset-password", "/api/iam/auth/activate"):
        assert path in spec["paths"]
    login(client, "admin.a")
    db.expire_all()
    actions = db.execute(select(AuthEvent.action).distinct()).scalars().all()
    assert "auth.login" in actions


def test_events_written_for_every_write(client, seeded, db, notifier):
    admin = login(client, "admin.a")["access_token"]
    h = auth_headers(admin)
    created = client.post("/api/iam/users", headers=h, json={
        "login_name": "audit.staff", "display_name": "审计员工", "mobile": "13500001111", "site_id": str(SITE_A)})
    uid = created.json()["user"]["id"]
    client.patch("/api/iam/users/%s" % uid, json={"display_name": "审计员工二"}, headers=h)
    client.post("/api/iam/users/%s/disable" % uid, json={"reason": "测试"}, headers=h)
    client.post("/api/iam/users/%s/enable" % uid, json={"reason": "测试"}, headers=h)
    client.post("/api/iam/users/%s/reset-password" % uid, headers=h)
    for _ in range(5):
        client.post("/api/iam/auth/login", json={"login_name": "audit.staff", "password": "Wrong-Pass-1"})
    client.post("/api/iam/users/%s/unlock" % uid, headers=h)
    db.expire_all()
    rows = db.execute(select(AuthEvent).where(AuthEvent.target_user_id == uuid.UUID(uid))).scalars().all()
    got = {r.action for r in rows}
    assert {"user.invite", "user.update", "user.disable", "user.enable",
            "user.reset_password", "user.unlock"} <= got
    # 管理动作的操作者是 admin.a；登录失败事件的操作者是本人
    admin_rows = [r for r in rows if r.action.startswith("user.")]
    assert admin_rows and all(r.actor_login == "admin.a" for r in admin_rows)
    assert all(r.created_at is not None for r in rows)
    assert all(r.target_user_id == uuid.UUID(uid) for r in rows)
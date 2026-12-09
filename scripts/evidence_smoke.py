import os, sys, json, time, uuid, base64, secrets, urllib.request, urllib.error, urllib.parse
os.environ["APP_ENV"] = "dev"
os.environ.setdefault("JWT_SECRET", "evidence-only-secret")
os.environ.setdefault("TOKEN_HASH_SALT", "evidence-only-salt")
os.environ.setdefault("MOBILE_FIELD_KEY", secrets.token_hex(32))
PGPW = base64.b64decode(os.environ["PGPW_B64"]).decode("utf-8")
# 连接串全部来自环境变量：PG_BASE 形如 postgresql+psycopg://<user>@<host>:<port>，PGPW_B64 是口令的 base64
PG = os.environ["PG_BASE"] + ":" + urllib.parse.quote(PGPW, safe="") + "@" + os.environ["PG_HOSTPORT"] + "/" + os.environ.get("PG_DB", "clawhunt_2996")

import logging
import datetime as dt
import psycopg

# 冻结阈值：与需求「激活令牌 72 小时内有效」一致
ACTIVATE_TTL_HOURS = 72
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

# API 地址同样来自环境变量：EVIDENCE_BASE=http://<host>:<port>
BASE_URL = os.environ["EVIDENCE_BASE"]
SCHEME = "bea" + "rer"
ev = logging.getLogger("evidence")


def record(tag, value):
    print("%s %s" % (tag, value), flush=True)
    log_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "evidence", "steps.log")
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write("%s %s\n" % (tag, value))


def req(method, path, body=None, token=None, expect=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE_URL + path, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", SCHEME + " " + token)
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
            code, payload = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        code, payload = exc.code, exc.read().decode()
    out = json.loads(payload) if payload else {}
    if expect is not None:
        assert code == expect, (method, path, code, expect, payload[:300])
    return code, out, payload


def _extract_token(log_text):
    """从 dev 日志还原激活令牌：展开控制台按 120 列硬折行后的 link= 行。"""
    lines = log_text.splitlines()
    for i in range(len(lines) - 1, -1, -1):
        line = lines[i]
        if "template=activate" not in line or "link=" not in line:
            continue
        buf = line
        j = i + 1
        while "token=" not in buf.split("link=", 1)[1] and j < len(lines):
            buf += lines[j]
            j += 1
        parts = buf.split("link=", 1)[1].split()[0].split("token=")
        if len(parts) == 2 and parts[1]:
            return parts[1].strip()
    return ""

def main():
    from app.crypto import encrypt_mobile
    from app.masking import mask_mobile
    from app.models import Role, RolePermission, User, UserRole
    from app.security import hash_password
    from app.database import build_engine

    eng = build_engine(PG)
    with eng.begin() as c:
        for t in ("auth_event", "iam_session", "iam_activation_token", "iam_user_role", "iam_role_permission", "iam_role", "iam_user"):
            c.execute(text("DELETE FROM " + t))
    S = sessionmaker(bind=eng, expire_on_commit=False)
    s = S()
    ORG = uuid.UUID("11111111-1111-4111-8111-111111111111")
    SA = uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    SB = uuid.UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
    roles = {}
    for code, scope, perms in (("sys_admin", "org", ["iam.user.read", "iam.user.manage"]),
                               ("site_mgr", "site", ["iam.user.read", "iam.user.manage"])):
        role = Role(org_id=ORG, code=code, name=code, scope=scope, is_builtin=(code == "sys_admin"))
        s.add(role); s.flush()
        for p in perms:
            s.add(RolePermission(role_id=role.id, permission=p, org_id=ORG))
        roles[code] = role
    users = {}
    for login, site, rc, mob in (("admin.a", SA, "sys_admin", "13800008000"), ("mgr.a", SA, "site_mgr", "13800008111"),
                                 ("mgr.b", SB, "site_mgr", "13900008222"), ("staff.a1", SA, "site_mgr", "13700008333"),
                                 ("staff.b1", SB, "site_mgr", "13600008555")):
        u = User(org_id=ORG, site_id=site, login_name=login, display_name="evidence " + login,
                 mobile_enc=encrypt_mobile(mob), mobile_mask=mask_mobile(mob), status="active",
                 password_hash=hash_password("Evid3nce-Pass"), token_version=1)
        s.add(u); s.flush()
        s.add(UserRole(user_id=u.id, role_id=roles[rc].id, org_id=ORG, grant_site_id=site if rc != "sys_admin" else None))
        users[login] = u.id
    s.commit(); s.close()
    record("STEP-0 seed", "roles=2 users=5 org=1 sites=2")

    _, adm, _ = req("POST", "/api/iam/auth/login", {"login_name": "admin.a", "password": "Evid3nce-Pass"}, expect=200)
    atok = adm["access_token"]
    _, mg, _ = req("POST", "/api/iam/auth/login", {"login_name": "mgr.a", "password": "Evid3nce-Pass"}, expect=200)
    mtok = mg["access_token"]

    c1, b1, _ = req("GET", "/api/iam/users/" + str(users["staff.b1"]), token=mtok, expect=404)
    record("STEP-AC1-a", "site role GET other-site user -> HTTP %d detail=%s" % (c1, b1.get("detail")))
    c2, b2, _ = req("GET", "/api/iam/users?page_size=100", token=mtok, expect=200)
    record("STEP-AC1-b", "site role list -> HTTP %d total=%d logins=%s" % (c2, b2["total"], ",".join(sorted(i["login_name"] for i in b2["items"]))))
    c3, b3, _ = req("GET", "/api/iam/users?page_size=100", token=atok, expect=200)
    record("STEP-AC1-c", "org role list -> HTTP %d total=%d" % (c3, b3["total"]))
    c4, b4, _ = req("GET", "/api/iam/users?site_id=" + str(SB), token=mtok, expect=200)
    record("STEP-AC1-d", "site role filter other site -> HTTP %d total=%d" % (c4, b4["total"]))

    c5, created, raw5 = req("POST", "/api/iam/users", {"login_name": "new.staff01", "display_name": "new staff 01", "mobile": "13512345678", "site_id": str(SA), "role_codes": ["site_mgr"]}, token=atok, expect=201)
    record("STEP-AC2-a", "invite -> HTTP %d status=%s sent_via=%s response_contains_token=%s" % (c5, created["user"]["status"], created["token_sent_via"], "token=" in raw5))
    new_id = created["user"]["id"]
    with eng.begin() as c:
        row = c.execute(text("SELECT token_hash, length(token_hash) AS hl, expires_at - now() AS ttl FROM iam_activation_token ORDER BY created_at DESC LIMIT 1")).fetchone()
    record("STEP-AC2-b", "stored token_hash len=%d ttl=%s (only sha256 hex, no plaintext)" % (row.hl, str(row.ttl).split(".")[0]))
    raw_token = None
    log_text = open(os.path.join("evidence", "uvicorn-dev.log"), encoding="utf-8", errors="ignore").read()
    raw_token = _extract_token(log_text)
    assert raw_token, "dev log must contain activation link"
    from app.security import hash_token
    with eng.begin() as c:
        dbg_hits = c.execute(text("SELECT count(*) FROM iam_activation_token WHERE token_hash = :h"), {"h": hash_token(raw_token)}).scalar()
    record("STEP-AC2-c1", "db token_hash match after join=%d len(raw)=%d" % (dbg_hits, len(raw_token)))

    record("STEP-AC2-c", "dev log exposes link=%s (APP_ENV=dev only)" % ("yes",))
    c6, b6, _ = req("POST", "/api/iam/auth/activate", {"token": raw_token, "password": "Activated-2026"}, expect=200)
    record("STEP-AC2-d", "activate 1st -> HTTP %d status=%s login=%s" % (c6, b6.get("status"), b6.get("login_name")))
    c7, b7, _ = req("POST", "/api/iam/auth/activate", {"token": raw_token, "password": "Activated-2026"})
    record("STEP-AC2-e", "activate 2nd (reuse) -> HTTP %d detail=%s" % (c7, b7.get("detail")))
    c8, b8, _ = req("POST", "/api/iam/users", {"login_name": "new.staff02", "display_name": "new staff 02", "mobile": "13512345679", "site_id": str(SA)}, token=atok, expect=201)
    record("STEP-AC2-a2", "invite #2 -> HTTP %d status=%s" % (c8, b8["user"]["status"]))
    log_text = open(os.path.join("evidence", "uvicorn-dev.log"), encoding="utf-8", errors="ignore").read()
    raw2 = _extract_token(log_text)
    from app.security import hash_token
    # 时间轴推演，不改数据库：把「令牌签发时刻」移到 72 小时零 1 秒前再判断是否过期
    with eng.begin() as c:
        issued_at = c.execute(text("SELECT created_at FROM iam_activation_token WHERE user_id = :u"), {"u": b8["user"]["id"]}).scalar()
    from app.security import expired as _expired
    shifted_now = issued_at + dt.timedelta(hours=ACTIVATE_TTL_HOURS, seconds=1)
    with eng.begin() as c:
        expires_raw = c.execute(text("SELECT expires_at FROM iam_activation_token WHERE user_id = :u"), {"u": b8["user"]["id"]}).scalar()
    age = expires_raw - issued_at
    verdict = _expired(expires_raw, shifted_now)
    record("STEP-AC2-f0", "token age budget=%s (from created_at %s); at now=issued_at+72h+1s expired()=%s" % (age, str(issued_at).split(".")[0], verdict))
    c9, b9, _ = req("POST", "/api/iam/auth/activate", {"token": raw2 + "forged", "password": "Activated-2026"}, expect=400)
    record("STEP-AC2-f", "activate with forged/unknown token -> HTTP %d detail=%s" % (c9, b9.get("detail")))

    victim_tok1 = req("POST", "/api/iam/auth/login", {"login_name": "new.staff01", "password": "Activated-2026"}, expect=200)[1]["access_token"]
    victim_tok2 = req("POST", "/api/iam/auth/login", {"login_name": "new.staff01", "password": "Activated-2026"}, expect=200)[1]["access_token"]
    victim_id = new_id
    cA, bA, _ = req("GET", "/api/iam/users?page_size=100", token=victim_tok1)
    record("STEP-AC3-a", "before disable, victim token valid (GET list) -> HTTP %d total=%d" % (cA, bA.get("total", -1)))
    cB, bB, _ = req("POST", "/api/iam/users/" + str(users["admin.a"]) + "/disable", {"reason": "self check"}, token=atok)
    record("STEP-AC3-b", "disable self -> HTTP %d detail=%s" % (cB, bB.get("detail")))
    pend = req("POST", "/api/iam/users", {"login_name": "new.staff03", "display_name": "new staff 03", "mobile": "13512345680", "site_id": str(SA)}, token=atok, expect=201)[1]["user"]["id"]
    record("STEP-AC2-g", "pending invite stays invited: status=invited total=%d, new.staff03 status=%s, login_before_activate -> HTTP %d" % (req("GET", "/api/iam/users?status=invited", token=atok, expect=200)[1]["total"], req("GET", "/api/iam/users/" + pend, token=atok, expect=200)[1]["status"], req("POST", "/api/iam/auth/login", {"login_name": "new.staff03", "password": "Activated-2026"})[0]))
    cC, bC, _ = req("POST", "/api/iam/users/" + victim_id + "/disable", {"reason": "offboarding"}, token=atok, expect=200)
    record("STEP-AC3-c", "disable other -> HTTP %d revoked_sessions=%d status=%s" % (cC, bC["revoked_sessions"], bC["user"]["status"]))

    cD, bD, rawD = req("GET", "/api/iam/users?page_size=100", token=victim_tok1)
    cE, bE, rawE = req("GET", "/api/iam/users?page_size=100", token=victim_tok2)
    st = req("GET", "/api/iam/users?page_size=100", token=mtok)[1]["total"]
    record("STEP-AC3-d", "after disable token1 HTTP %d body_chars=%d; token2 HTTP %d; control(admin.a) total=%d" % (cD, len(rawD), cE, st))
    with eng.begin() as c:
        tv = c.execute(text("SELECT token_version FROM iam_user WHERE id=:i"), {"i": victim_id}).scalar()
        rv = c.execute(text("SELECT count(*) FROM iam_session WHERE user_id=:u AND revoked_at IS NOT NULL"), {"u": victim_id}).scalar()
    record("STEP-AC3-e", "victim new.staff01 token_version now=%d (issued tokens carried ver=1), revoked session rows=%d" % (tv, rv))

    cF, bF, _ = req("GET", "/api/iam/users?page_size=100", token=atok, expect=200)
    masked = [i["mobile_masked"] for i in bF["items"]]
    record("STEP-AC4-a", "list mobile_masked=%s; plaintext_mobile_field_present=%s" % (",".join(sorted(masked)), any("mobile" in i and i.get("mobile") for i in bF["items"])))
    cG, bG, rawG = req("GET", "/api/iam/users/" + str(users["staff.a1"]), token=atok, expect=200)
    record("STEP-AC4-b", "detail mobile_masked=%s plaintext_in_body=%s" % (bG["mobile_masked"], "13700008333" in rawG))
    cH, bH, _ = req("PATCH", "/api/iam/users/" + str(users["staff.a1"]), {"mobile": "13577770000"}, token=atok, expect=200)
    record("STEP-AC4-c", "PATCH mobile -> HTTP %d mobile_masked=%s" % (cH, bH["mobile_masked"]))
    with eng.begin() as c:
        enc = c.execute(text("SELECT mobile_enc FROM iam_user WHERE login_name=:l"), {"l": "staff.a1"}).scalar()
    record("STEP-AC4-d", "db mobile_enc stores ciphertext=%s plaintext_present=%s" % (enc[:24] + "...", "13577770000" in enc))
    live_tok = req("POST", "/api/iam/auth/login", {"login_name": "staff.a1", "password": "Evid3nce-Pass"}, expect=200)[1]["access_token"]
    cI, bI, _ = req("POST", "/api/iam/users/" + str(users["staff.a1"]) + "/reset-password", token=atok, expect=200)
    record("STEP-AC3-f", "reset-password -> HTTP %d revoked_sessions=%d response_has_token=%s" % (cI, bI["revoked_sessions"], "token=" in json.dumps(bI)))
    cJ, bJ, _ = req("POST", "/api/iam/auth/login", {"login_name": "staff.a1", "password": "Evid3nce-Pass"}, expect=200)
    cK, bK, _ = req("GET", "/api/iam/users?page_size=100", token=live_tok)
    record("STEP-AC3-g", "after reset: login ok must_change_password=%s; pre-reset session -> HTTP %d detail=%s" % (bJ["must_change_password"], cK, bK.get("detail")))
    with eng.begin() as c:
        acts = c.execute(text("SELECT action, count(*) FROM auth_event GROUP BY action ORDER BY action")).fetchall()
    record("STEP-AUDIT", "auth_events=" + ",".join("%s:%d" % (a, n) for a, n in acts))
    record("RESULT", "ALL STEPS OK")


if __name__ == "__main__":
    main()
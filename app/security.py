"""密码策略、令牌哈希与会话令牌。"""
import hashlib
import hmac
import re
import secrets
import time
from datetime import datetime, timedelta, timezone

import jwt

from .config import settings

PASSWORD_MIN_LEN = 10
PASSWORD_MAX_LEN = 128
_UPPER = re.compile(r"[A-Z]")
_LOWER = re.compile(r"[a-z]")
_DIGIT = re.compile(r"[0-9]")
_SYMBOL = re.compile(r"[^A-Za-z0-9]")
_BLOCKLIST = {"password1A", "qwerty123A", "letmein123A", "changeme123A"}


class PasswordPolicyError(ValueError):
    def __init__(self, rule: str) -> None:
        super().__init__(rule)
        self.rule = rule


def validate_password(pwd: str) -> None:
    """密码策略：10-128 位，必须同时含大写、小写、数字、符号，且不在弱口令名单。"""
    if not pwd or len(pwd) < PASSWORD_MIN_LEN:
        raise PasswordPolicyError("min_length")
    if len(pwd) > PASSWORD_MAX_LEN:
        raise PasswordPolicyError("max_length")
    for checker, rule in ((_UPPER, "need_upper"), (_LOWER, "need_lower"), (_DIGIT, "need_digit"), (_SYMBOL, "need_symbol")):
        if not checker.search(pwd):
            raise PasswordPolicyError(rule)
    if pwd.lower() in {b.lower() for b in _BLOCKLIST}:
        raise PasswordPolicyError("blocklisted")


def _pbkdf2(pwd: str, salt: bytes, iterations: int = 12000) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), salt, iterations)


def hash_password(pwd: str) -> str:
    """存储用口令哈希（PBKDF2-HMAC-SHA256 + 随机盐），不存明文。"""
    salt = secrets.token_bytes(16)
    digest = _pbkdf2(pwd, salt)
    return "pbkdf2_sha256$12000$%s$%s" % (salt.hex(), digest.hex())


def verify_password(pwd: str, stored: str) -> bool:
    try:
        algo, iters, salt_hex, digest_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        digest = _pbkdf2(pwd, bytes.fromhex(salt_hex), int(iters))
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, AttributeError):
        return False


def new_raw_token(nbytes: int = 32) -> str:
    """一次性令牌原文：只在内存中出现一次，库中只落哈希。"""
    return secrets.token_urlsafe(nbytes)


def hash_token(raw: str) -> str:
    """sha256(盐 + 原文)。盐来自 TOKEN_HASH_SALT 环境变量，数据库泄露也无法反推原文。"""
    return hashlib.sha256((settings.token_hash_salt + raw).encode("utf-8")).hexdigest()


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def expired(deadline: datetime, now: datetime | None = None) -> bool:
    ref = now or now_utc()
    if deadline.tzinfo is None:
        deadline = deadline.replace(tzinfo=timezone.utc)
    return ref >= deadline


def issue_access_token(user_id: str, org_id: str | None, session_id: str, token_version: int) -> tuple[str, int]:
    """签发访问令牌，令牌内带 token_version；停用时版本号自增即可整体失效。"""
    ttl = settings.access_ttl_seconds
    issued = int(time.time())
    payload = {
        "sub": user_id,
        "org": org_id,
        "sid": session_id,
        "ver": token_version,
        "iss": settings.jwt_issuer,
        "iat": issued,
        "exp": issued + ttl,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256"), ttl


def decode_access_token(token: str) -> dict:
    return jwt.decode(token, settings.jwt_secret, algorithms=["HS256"], issuer=settings.jwt_issuer)


def ttl_deadline(hours: int) -> datetime:
    return now_utc() + timedelta(hours=hours)

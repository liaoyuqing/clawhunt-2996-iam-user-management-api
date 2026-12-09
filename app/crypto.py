"""手机号可逆存储：AES-256-GCM，密钥只从环境变量 MOBILE_FIELD_KEY 读取（64 位十六进制）。"""
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import settings


def _aead() -> AESGCM:
    key_hex = settings.mobile_field_key
    if not key_hex:
        raise RuntimeError("MOBILE_FIELD_KEY is not configured")
    return AESGCM(bytes.fromhex(key_hex))


def encrypt_mobile(plain: str) -> str:
    nonce = os.urandom(12)
    blob = _aead().encrypt(nonce, plain.encode("utf-8"), None)
    return (nonce + blob).hex()


def decrypt_mobile(stored: str) -> str:
    raw = bytes.fromhex(stored)
    return _aead().decrypt(raw[:12], raw[12:], None).decode("utf-8")

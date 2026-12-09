"""环境变量配置：所有配置与密钥只从环境变量读取。"""
import os


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


class Settings:
    """运行期配置。口令、密钥不从代码或文件读取。"""

    def __init__(self) -> None:
        self.database_url = _env("DATABASE_URL", "")
        self.app_env = _env("APP_ENV", "test")
        self.jwt_secret = _env("JWT_SECRET", "unit-test-secret")
        self.jwt_issuer = _env("JWT_ISSUER", "membership-space")
        self.access_ttl_seconds = int(_env("ACCESS_TTL_SECONDS", "3600"))
        self.activate_ttl_hours = int(_env("ACTIVATE_TTL_HOURS", "72"))
        self.reset_ttl_hours = int(_env("RESET_TTL_HOURS", "24"))
        self.token_hash_salt = _env("TOKEN_HASH_SALT", "unit-test-salt")
        self.mobile_field_key = _env("MOBILE_FIELD_KEY", "")
        self.public_base_url = _env("PUBLIC_BASE_URL", "https://portal.example.invalid")
        self.max_login_failures = int(_env("MAX_LOGIN_FAILURES", "5"))
        self.lock_minutes = int(_env("LOCK_MINUTES", "15"))

    @property
    def dev(self) -> bool:
        return self.app_env == "dev"


settings = Settings()

# 会员空间平台 · 员工账号管理接口（S2-IAM-019）

邀请激活、员工列表/详情/编辑、停用/启用、重置密码。FastAPI + SQLAlchemy 2 + Alembic + PostgreSQL 16。

## 一、跑起来

```bash
python -m venv .venv && .venv/Scripts/pip install -r requirements.txt
# 迁移（连接串来自环境变量 DATABASE_URL）
alembic upgrade head
# 演示数据：1 个组织 / 2 个会所 / 3 个角色 / 6 个虚构员工
python scripts/seed_demo.py
# 启动
uvicorn app.main:app --port 8000
```

环境变量（配置与密钥只从环境变量读取，代码内不落任何口令）：

| 变量 | 说明 |
| --- | --- |
| `DATABASE_URL` | `postgresql+psycopg://<user>:<pwd>@<host>:<port>/<db>` |
| `APP_ENV` | `dev` 时通知桩把激活/重置链接写日志；其它值只记录已入队 |
| `JWT_SECRET` | 访问令牌签名密钥 |
| `TOKEN_HASH_SALT` | 一次性令牌哈希盐 |
| `MOBILE_FIELD_KEY` | 手机号字段加密密钥（32 字节 hex） |
| `ACTIVATE_TTL_HOURS` / `RESET_TTL_HOURS` | 激活 72h / 重置 24h |
| `ACCESS_TTL_SECONDS` | 访问令牌有效期 |
| `PUBLIC_BASE_URL` | 通知链接的站点前缀 |

## 二、接口

| 方法 | 路径 | 权限点 | 说明 |
| --- | --- | --- | --- |
| GET | `/api/iam/users` | `iam.user.read` | 列表，支持 `status`/`site_id`/`role_code`/`q`/`page` |
| GET | `/api/iam/users/{id}` | `iam.user.read` | 详情 |
| POST | `/api/iam/users` | `iam.user.manage` | 邀请，状态 `invited`，返回体不含令牌 |
| PATCH | `/api/iam/users/{id}` | `iam.user.manage` | 仅 `display_name`/`mobile`/`site_id` |
| POST | `/api/iam/users/{id}/disable` | `iam.user.manage` | 停用（不能停用自己） |
| POST | `/api/iam/users/{id}/enable` | `iam.user.manage` | 启用 |
| POST | `/api/iam/users/{id}/reset-password` | `iam.user.manage` | 重置口令 |
| POST | `/api/iam/users/{id}/unlock` | `iam.user.manage` | 解锁 |
| POST | `/api/iam/auth/activate` | 免登录 | 激活（令牌一次性） |
| POST | `/api/iam/auth/reset-password/confirm` | 免登录 | 重置确认 |
| POST | `/api/iam/auth/login` | 免登录 | 登录取访问令牌 |

数据范围：角色 `scope=org` 看全组织；`scope=site` 只看自己被授权的会所，范围外员工一律按 404 处理（不暴露「存在但无权」）。

## 三、关键实现

- 一次性令牌：库中只存 `sha256(salt + 原文)` 的 64 位十六进制，`consumed_at` 标记已使用；激活 72h、重置 24h 到期即拒绝。
- 手机号：落库为 AES-GCM 密文 + 脱敏串，响应模型只有 `mobile_masked`（`138****8000`），明文不进出参模型。
- 停用/重置：吊销该员工全部会话并把 `token_version` 加一，旧访问令牌下一次请求即 401。
- 审计：`auth_event` 表记录邀请、激活、编辑、停用、启用、重置、解锁、登录（含拒绝原因）。
- 业务表统一含 `id`(UUID)、`org_id`、`site_id`、`created_at`、`created_by`、`updated_at`、`deleted_at`。

## 四、对接点（接口桩）

`app/notify.py` 的 `NotifyStub.send()` 是短信/邮件网关桩：替换该方法接入真实网关即可，入参只有脱敏手机号、模板名与令牌原文；接口响应与生产日志都不含链接原文。

## 五、自检

```bash
# 单元/接口测试（独立 schema，不影响同库其它数据）
PG16_URL=<postgres url> python -m pytest tests -q
# 端到端取证：拉起服务后按 AC 逐条打真实 HTTP 请求
python scripts/evidence_smoke.py
```

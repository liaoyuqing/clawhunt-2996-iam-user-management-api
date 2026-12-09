"""通知接口桩：激活/重置链接只经此通道外发，接口响应与日志（非 dev）都不含链接原文。"""
import logging

from .config import Settings

log = logging.getLogger("app.notify")


class NotifyStub:
    """第三方短信/邮件网关的接口桩。对接点：替换 send()，入参为收件人脱敏手机号与模板参数。"""

    channel = "notify_stub"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.sent: list[dict] = []

    def send(self, *, mobile_masked: str, template: str, token: str) -> None:
        link = "%s/%s?token=%s" % (self.settings.public_base_url.rstrip("/"), template, token)
        self.sent.append({"mobile_masked": mobile_masked, "template": template, "token": token})
        if self.settings.dev:
            log.warning("notify dev-link template=%s mobile=%s link=%s", template, mobile_masked, link)
        else:
            log.info("notify queued template=%s mobile=%s", template, mobile_masked)

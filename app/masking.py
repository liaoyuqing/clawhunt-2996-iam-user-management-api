"""手机号脱敏：序列化层统一输出 138****8000 形式，明文不进食响应模型。"""


def mask_mobile(mobile: str) -> str:
    """11 位手机号保留前 3 后 4；其它长度按统一规则保留首尾位数。"""
    digits = "".join(ch for ch in mobile if ch.isdigit())
    if len(digits) == 11:
        return digits[:3] + "****" + digits[-4:]
    if len(digits) <= 6:
        return "*" * len(digits)
    return digits[:3] + "*" * (len(digits) - 5) + digits[-2:]

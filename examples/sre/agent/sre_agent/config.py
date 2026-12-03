"""Agent configuration from the environment (design/14 §2.2); invalid values exit 2."""

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

DNS_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
EFFORTS = ("low", "medium", "high", "xhigh", "max")
LOG_LEVELS = ("debug", "info", "warning", "error")


class InvalidConfig(Exception):
    pass


@dataclass(frozen=True)
class Config:
    mcp_url: str
    model: str
    effort: str
    namespaces: tuple[str, ...]
    sweep_interval: int
    max_turns: int
    approval_poll: int
    approval_max_wait: int
    log_level: str

    @classmethod
    def from_env(cls, env: dict[str, str]) -> "Config":
        url = env.get("FORT_TOOL_OPS_URL", "")
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise InvalidConfig("FORT_TOOL_OPS_URL must be an http(s) URL")
        namespaces = tuple(env.get("SRE_NAMESPACES", "checkout,payments").split(","))
        if not all(DNS_LABEL.match(ns) for ns in namespaces):
            raise InvalidConfig("SRE_NAMESPACES must be comma-separated DNS labels")
        model = env.get("SRE_MODEL", "claude-opus-5-5")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.\-]{0,99}", model):
            raise InvalidConfig("SRE_MODEL is not a model id")
        return cls(
            mcp_url=url,
            model=model,
            effort=_choice(env, "SRE_EFFORT", "medium", EFFORTS),
            namespaces=namespaces,
            sweep_interval=_int(env, "SRE_SWEEP_INTERVAL_SECONDS", 300, 30, 3600),
            max_turns=_int(env, "SRE_MAX_TURNS", 30, 1, 200),
            approval_poll=_int(env, "SRE_APPROVAL_POLL_SECONDS", 15, 1, 300),
            approval_max_wait=_int(env, "SRE_APPROVAL_MAX_WAIT_SECONDS", 960, 60, 86400),
            log_level=_choice(env, "SRE_LOG_LEVEL", "info", LOG_LEVELS),
        )


def _int(env: dict[str, str], name: str, default: int, lo: int, hi: int) -> int:
    raw = env.get(name, str(default))
    if not re.fullmatch(r"[0-9]{1,6}", raw) or not lo <= int(raw) <= hi:
        raise InvalidConfig(f"{name} must be an integer in {lo}..{hi}")
    return int(raw)


def _choice(env: dict[str, str], name: str, default: str, allowed: tuple[str, ...]) -> str:
    value = env.get(name, default)
    if value not in allowed:
        raise InvalidConfig(f"{name} must be one of {', '.join(allowed)}")
    return value

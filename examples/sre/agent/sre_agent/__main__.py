"""Entrypoint: `python3.12 -m sre_agent` runs the sweep loop forever (design/14 §3.1)."""

import os
import sys
import time

import anthropic

from .config import Config, InvalidConfig
from .fort_errors import ConfigError, StopSignal, TransientError
from .log import log, set_level
from .loop import Agent
from .mcp_http import McpHttp


def main(env: dict[str, str]) -> int:
    try:
        cfg = Config.from_env(env)
    except InvalidConfig as e:
        log("error", "invalid configuration", detail=str(e))
        return 2
    if not env.get("ANTHROPIC_API_KEY"):  # a placeholder in the sandbox; never logged
        log("error", "invalid configuration", detail="ANTHROPIC_API_KEY is not set")
        return 2
    set_level(cfg.log_level)
    agent = Agent(cfg, McpHttp(cfg.mcp_url), anthropic.Anthropic())
    log("info", "sre-agent started", model=cfg.model, namespaces=",".join(cfg.namespaces))
    backoff = 5
    while True:
        try:
            agent.sweep()
            delay, backoff = cfg.sweep_interval, 5
        except StopSignal as stop:
            log("info", "stopped by operator", code=str(stop))
            while True:  # Fort stops the sandbox; never act again in this process
                time.sleep(3600)
        except ConfigError as e:
            log("error", "the gate refused the MCP handshake", code=str(e))
            return 3
        except TransientError as e:
            log("error" if e.kind.startswith("relay_") else "warning", "sweep failed", kind=e.kind)
            delay, backoff = min(backoff, cfg.sweep_interval), min(backoff * 2, 60)
        time.sleep(delay)


if __name__ == "__main__":
    sys.exit(main(dict(os.environ)))

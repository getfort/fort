from types import SimpleNamespace

import pytest
from conftest import result

from sre_agent import __main__ as entry
from sre_agent.config import Config
from sre_agent.fort_errors import ConfigError, Outcome, StopSignal
from sre_agent.loop import Agent, tool_result

ENV = {"FORT_TOOL_OPS_URL": "http://relay.test/tools/ops/mcp", "ANTHROPIC_API_KEY": "openshell:resolve:env:X"}


def test_tool_errors_reach_the_model_as_is_error():
    out = Outcome("result", result=result(1, {"error": "ops_error:same_revision"}, is_error=True).json()["result"])
    block = tool_result("toolu_1", out)
    assert block["is_error"] is True and "ops_error:same_revision" in block["content"]


def test_refusal_abandons_the_incident():
    llm = SimpleNamespace(messages=SimpleNamespace(create=lambda **kw: SimpleNamespace(stop_reason="refusal")))
    mcp = SimpleNamespace(call=lambda frozen: pytest.fail("no tool call after a refusal"))
    Agent(Config.from_env(ENV), mcp, llm).investigate("checkout", {"name": "checkout-api"})


def test_handshake_refusal_exits_3(monkeypatch):
    monkeypatch.setattr(Agent, "sweep", lambda self: (_ for _ in ()).throw(ConfigError("arc_deny_server_unknown")))
    assert entry.main(ENV) == 3


def test_stop_idles_forever(monkeypatch, capsys):
    monkeypatch.setattr(Agent, "sweep", lambda self: (_ for _ in ()).throw(StopSignal("arc_stop_agent")))
    naps = []

    def sleep(seconds):
        naps.append(seconds)
        if len(naps) == 3:
            raise KeyboardInterrupt  # end the test; the agent itself never leaves this loop

    monkeypatch.setattr(entry.time, "sleep", sleep)
    with pytest.raises(KeyboardInterrupt):
        entry.main(ENV)
    assert naps == [3600] * 3 and "stopped by operator" in capsys.readouterr().out

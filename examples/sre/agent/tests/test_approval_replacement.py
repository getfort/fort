"""A retry that returns a different approval id says only that (SPA-519): the id cannot tell
expiry from a spent grant or another lifecycle change (design/03 §3.17). An unanswered transport
retry keeps the stronger unknown-outcome warning; an answered platform failure does not."""

import json
import re
from types import SimpleNamespace

import httpx
import pytest
from conftest import ASK_ID, FakeMcp, denied

from sre_agent.config import Config
from sre_agent.loop import Agent
from sre_agent.mcp_http import McpHttp

NEW_ID = "01jbb3x7k2m9q4r8s6t0v1w2y4"
TOOL = "restart_deployment"
ARG_MARKER = "arg-marker-7f3a"
CRED_MARKER = "cred-marker-91c2"
ARGS = {"namespace": "checkout", "name": "checkout-api", "reason": ARG_MARKER, "token": CRED_MARKER}
NEUTRAL = (f"Fort Warden: retry returned a different approval ID (previous: {ASK_ID}). "
           "Check the current state before acting.")
UNKNOWN = (f"Fort Warden: the outcome after approval {ASK_ID} is unknown (a retry got no answer). "
           "Check the current state before acting.")


def timeout(_request_id):
    raise httpx.ReadTimeout(f"read timed out ({CRED_MARKER})")


ASK_A = lambda i: denied(f"arc_ask_{ASK_ID}")  # noqa: E731
ASK_B = lambda i: denied(f"arc_ask_{NEW_ID}")  # noqa: E731
FAIL = lambda i: denied("arc_fail_timeout")  # noqa: E731
SEQUENCES = {
    "plain": [ASK_A, ASK_A, ASK_B],
    "transport": [ASK_A, timeout, ASK_A, ASK_B],
    "platform": [ASK_A, FAIL, ASK_A, ASK_B],
}


def run_tool(answers):
    """One `run_tool` of a fixed call; returns its result, the tool's request bodies and sleeps."""
    mcp = FakeMcp({TOOL: answers})
    now, slept = [0.0], []

    def sleep(s):
        slept.append(s)
        now[0] += s

    config = Config.from_env({"FORT_TOOL_OPS_URL": "http://relay.test/tools/ops/mcp", "SRE_NAMESPACES": "checkout"})
    agent = Agent(config, McpHttp(config.mcp_url, transport=httpx.MockTransport(mcp)), llm=None,
                  sleep=sleep, clock=lambda: now[0])
    out = agent.run_tool(SimpleNamespace(id="toolu_fixed", name=TOOL, input=ARGS))
    return out, mcp.bodies.get(TOOL, []), slept


def assert_identical_retries(bodies, attempts):
    """Every attempt carries the fixture's arguments, byte-identical, under a fresh request id."""
    assert len(bodies) == attempts
    first = re.fullmatch(rb'.*"arguments":(\{.*\})\},"id":\d+\}', bodies[0], re.S).group(1)
    assert json.loads(first) == ARGS
    for body in bodies:
        raw = re.fullmatch(rb'.*"arguments":(\{.*\})\},"id":\d+\}', body, re.S).group(1)
        assert raw == first
    ids = [json.loads(b)["id"] for b in bodies]
    assert len(set(ids)) == len(ids)


def test_sre_006_replacement_ask_does_not_claim_expiry():
    # contract: SRE-006
    out, bodies, slept = run_tool(SEQUENCES["plain"])
    assert out == {"type": "tool_result", "tool_use_id": "toolu_fixed", "content": NEUTRAL, "is_error": True}
    assert "expired" not in out["content"] and "without a decision" not in out["content"]
    assert slept == [15, 15]
    assert_identical_retries(bodies, 3)  # no poll of the new approval


def test_sre_006_transport_timeout_then_replacement_is_unknown():
    # contract: SRE-006
    out, bodies, slept = run_tool(SEQUENCES["transport"])
    assert out["is_error"] and out["content"] == UNKNOWN
    assert slept == [15, 60, 15]
    assert_identical_retries(bodies, 4)


def test_sre_006_fail_then_replacement_does_not_claim_expiry():
    # contract: SRE-006
    out, bodies, slept = run_tool(SEQUENCES["platform"])
    assert out["is_error"] and out["content"] == NEUTRAL
    assert "no answer" not in out["content"]
    assert slept == [15, 60, 15]
    assert_identical_retries(bodies, 4)


@pytest.mark.parametrize("sequence", sorted(SEQUENCES))
def test_sec_002_approval_replacement_logs_no_sensitive_data(sequence, capsys):
    # contract: SEC-002
    _, bodies, _ = run_tool(SEQUENCES[sequence])
    assert ARG_MARKER.encode() in bodies[0] and CRED_MARKER.encode() in bodies[0], "the markers were sent"
    captured = capsys.readouterr()
    events = [json.loads(line) for line in captured.out.splitlines() if line.startswith("{")]
    msgs = [e["msg"] for e in events]
    assert "approval pending" in msgs and "approval ended" in msgs
    ended = next(e for e in events if e["msg"] == "approval ended")
    assert (ended["approval"], ended["new_approval"]) == (ASK_ID, NEW_ID)
    if sequence != "plain":
        assert "approval retry failed" in msgs
    for stream in (captured.out, captured.err):
        assert ARG_MARKER not in stream and CRED_MARKER not in stream
        assert '"arguments"' not in stream and "read timed out" not in stream

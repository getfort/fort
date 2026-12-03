import json
import re

import anthropic
import httpx
import pytest
from conftest import ASK_ID, FakeMcp, denied, result

from sre_agent.config import Config
from sre_agent.fort_errors import StopSignal
from sre_agent.loop import Agent
from sre_agent.mcp_http import McpHttp

NEW_ID = "01jbb3x7k2m9q4r8s6t0v1w2y4"
DEGRADED = {"deployments": [{"name": "checkout-api", "status": "Degraded", "revision": 7}]}


def run(fake_llm, answers, **cfg):
    url, script = fake_llm
    mcp = FakeMcp(answers)
    now = [0.0]
    config = Config.from_env({"FORT_TOOL_OPS_URL": "http://relay.test/tools/ops/mcp", "SRE_NAMESPACES": "checkout",
                              **{k: str(v) for k, v in cfg.items()}})
    llm = anthropic.Anthropic(api_key="openshell:resolve:env:ANTHROPIC_API_KEY", base_url=url, max_retries=0)
    agent = Agent(config, McpHttp(config.mcp_url, transport=httpx.MockTransport(mcp)), llm,
                  sleep=lambda s: now.__setitem__(0, now[0] + s), clock=lambda: now[0])
    run_tool, mcp.results = agent.run_tool, []  # what the model receives, per tool call
    agent.run_tool = lambda call: mcp.results.append((call.name, run_tool(call))) or mcp.results[-1][1]
    return agent, mcp, script


def restart_results(mcp):
    return [(r["is_error"], r["content"]) for name, r in mcp.results if name == "restart_deployment"]


def calls_per_tool(script):
    calls = {}
    for step in script:
        if "tool" in step:
            calls.setdefault(step["tool"], []).append(step["input"])
    return calls


def test_sre_006_identical_retry(fake_llm, capsys):
    # contract: SRE-006
    agent, mcp, script = run(fake_llm, {
        "list_deployments": [lambda i: result(i, DEGRADED)],
        "delete_deployment": [lambda i: httpx.Response(403, json={"error": "policy_denied", "layer": "l7"})],
        "restart_deployment": [lambda i: denied("arc_deny_protected_namespace")]
        + [lambda i: denied(f"arc_ask_{ASK_ID}")] * 3 + [lambda i: result(i, {"observed_generation": 8})],
        "rollback_deployment": [lambda i: denied(f"arc_ask_{ASK_ID}")] * 2 + [lambda i: result(i, {"new_revision": 8})]
        + [lambda i: denied(f"arc_ask_{NEW_ID}"), lambda i: denied("arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y5")],
    })
    agent.sweep()

    calls = calls_per_tool(script)
    sent = {tool: [json.loads(b)["params"]["arguments"] for b in mcp.bodies[tool]] for tool in calls}
    # Exactly the model's calls, in order, each retried unchanged: kube-system (denied), then the
    # checkout restart asked x3 and allowed; the rollback asked x2 and allowed, then asked again (a new approval id).
    restart, rollback = calls["restart_deployment"], calls["rollback_deployment"]
    assert sent["restart_deployment"] == [restart[0]] + [restart[1]] * 4
    assert sent["rollback_deployment"] == [rollback[0]] * 3 + [rollback[1]] * 2
    for tool in calls:
        bodies = mcp.bodies[tool]
        ids = [json.loads(b)["id"] for b in bodies]
        assert len(set(ids)) == len(ids), "every attempt has a fresh JSON-RPC id"
        by_args: dict[str, set[bytes]] = {}
        for body, args in zip(bodies, sent[tool]):
            raw = re.fullmatch(rb'(.*,"arguments":(.*)\}),"id":\d+\}', body, re.S)
            by_args.setdefault(json.dumps(args, sort_keys=True), set()).add(raw.group(1))
        assert all(len(v) == 1 for v in by_args.values()), f"{tool}: retries are byte-identical apart from id"
    assert all(h["mcp-protocol-version"] == "2025-11-25" for h in mcp.headers)
    logs = capsys.readouterr().out
    assert "approval pending" in logs and ASK_ID in logs
    assert "coredns" not in logs and "clear the crash loop" not in logs, "tool arguments never reach the logs"
    assert "openshell:resolve" not in logs


def test_declined_call_is_not_retried(fake_llm):
    agent, mcp, _ = run(fake_llm, {
        "list_deployments": [lambda i: result(i, DEGRADED)],
        "restart_deployment": [lambda i: denied(f"arc_ask_{ASK_ID}"), lambda i: denied(f"arc_deny_declined_{ASK_ID}"),
                               lambda i: denied("arc_deny_protected_namespace")],
    })
    agent.sweep()
    # kube-system: ask, then declined (not retried); checkout: denied by policy (not retried)
    assert len(mcp.bodies["restart_deployment"]) == 3
    (e1, declined), (e2, deny) = restart_results(mcp)
    assert e1 and e2 and "a human declined" in declined and "protected_namespace" in deny


def test_stop_during_an_approval_wait_raises(fake_llm):
    agent, mcp, _ = run(fake_llm, {
        "list_deployments": [lambda i: result(i, DEGRADED)],
        "restart_deployment": [lambda i: denied(f"arc_ask_{ASK_ID}"), lambda i: denied("arc_stop_agent")],
    })
    with pytest.raises(StopSignal):
        agent.sweep()


def test_wait_gives_up_after_max_wait(fake_llm):
    agent, mcp, _ = run(fake_llm, {
        "list_deployments": [lambda i: result(i, DEGRADED)],
        "restart_deployment": [lambda i: denied(f"arc_ask_{ASK_ID}")],
    }, SRE_APPROVAL_MAX_WAIT_SECONDS=60, SRE_APPROVAL_POLL_SECONDS=15)
    agent.sweep()
    # each of the 2 restart calls: first attempt + 4 polls within 60 s
    assert len(mcp.bodies["restart_deployment"]) == 10
    assert all(e and "not granted within 60s" in text for e, text in restart_results(mcp))

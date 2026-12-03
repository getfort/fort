import json
import logging
import sys

from conftest import MCP_HEADERS, TOKEN, call, rpc
from ops_tools.__main__ import configure_logging

REASON = "SECRET-ARG-VALUE in the reason"


def _tool_calls(caplog) -> list[dict]:
    return [
        json.loads(r.getMessage()) for r in caplog.records if r.name == "ops_tools" and "tool_call" in r.getMessage()
    ]


def test_call_log_has_ids_but_no_argument_values(client, caplog):
    caplog.set_level(logging.INFO, logger="ops_tools")
    headers = MCP_HEADERS | {"x-fort-relay-token": TOKEN, "x-fort-agent": "sre/sre-agent\n", "x-fort-request": "n-1"}
    args = {"namespace": "checkout", "name": "checkout-api", "reason": REASON}
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "restart_deployment", "arguments": args},
    }
    assert client.post("/mcp", json=body, headers=headers).status_code == 200
    call(client, "bad\ntool", namespace="checkout")
    first, second = _tool_calls(caplog)
    assert first | {"ms": 0} == {
        "level": "info", "msg": "tool_call", "tool": "restart_deployment", "namespace": "checkout",
        "name": "checkout-api", "agent": "sre/sre-agent", "request": "n-1", "outcome": "ok", "ms": 0,
    }  # fmt: skip
    assert second["tool"] == "<unknown>" and second["outcome"] == "unknown_tool"
    assert "SECRET" not in caplog.text


def test_only_our_records_reach_stdout(client, capsys):
    root = logging.getLogger()
    saved = root.handlers[:], root.level
    try:
        configure_logging()
        root.handlers[0].setStream(sys.stdout)  # capsys swaps sys.stdout per test
        rpc(client, "tools/call", {"name": "restart_deployment", "arguments": f"reason={REASON}"})
        logging.getLogger("httpx").info("GET http://loki/?query=%s", REASON)
        logging.warning("root: %s", REASON)
        logging.getLogger("ops_tools").info("ours")
    finally:
        root.handlers[:], root.level = saved
    out = capsys.readouterr().out
    assert "ours" in out and "SECRET" not in out

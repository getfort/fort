import json

import httpx
import pytest
from conftest import ASK_ID, denied

from sre_agent.fort_errors import TransientError
from sre_agent.mcp_http import FrozenCall, McpHttp

ARGS = {"namespace": "checkout", "name": "checkout-api", "reason": "rev 7 crashes — roll back"}


def test_frozen_call_differs_only_in_the_id():
    # contract: SRE-006 (the mechanism: arguments are serialised once)
    call = FrozenCall("rollback_deployment", ARGS)
    first, second = call.body(1), call.body(2)
    assert first.removesuffix(b'"id":1}') == second.removesuffix(b'"id":2}')
    assert json.loads(first) == {"jsonrpc": "2.0", "method": "tools/call", "id": 1,
                                 "params": {"name": "rollback_deployment", "arguments": ARGS}}


def test_handshake_headers_and_session():
    seen = []

    def server(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        msg = json.loads(request.content)
        if msg["method"] == "initialize":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": msg["id"], "result": {}},
                                  headers={"mcp-session-id": "s1"})
        if msg["method"] == "notifications/initialized":
            return httpx.Response(202)
        return denied(f"arc_ask_{ASK_ID}") if len(seen) == 3 else httpx.Response(404)

    mcp = McpHttp("http://relay.test/tools/ops/mcp", transport=httpx.MockTransport(server))
    mcp.initialize()
    assert mcp.call(FrozenCall("restart_deployment", ARGS)).approval_id == ASK_ID
    with pytest.raises(TransientError, match="session_expired"):
        mcp.call(FrozenCall("restart_deployment", ARGS))
    assert [r.headers["mcp-protocol-version"] for r in seen] == ["2025-11-25"] * 4
    assert "mcp-session-id" not in seen[0].headers and seen[2].headers["mcp-session-id"] == "s1"
    assert seen[0].headers["accept"] == "application/json, text/event-stream"


def test_connection_reset_is_transient():
    def reset(request):
        raise httpx.RemoteProtocolError("peer closed connection")

    mcp = McpHttp("http://relay.test/tools/ops/mcp", transport=httpx.MockTransport(reset))
    with pytest.raises(TransientError, match="transport_RemoteProtocolError"):
        mcp.call(FrozenCall("get_logs", {"namespace": "checkout"}))


def test_non_json_arguments_are_refused_before_sending():
    with pytest.raises(ValueError):
        FrozenCall("query_metrics", {"window_minutes": float("nan")})

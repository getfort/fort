from pathlib import Path

import pytest
import yaml
from starlette.testclient import TestClient

from ops_tools.backend_fake import FakeBackend
from ops_tools.server import build_app

ROOT = Path(__file__).resolve().parents[1]
SCENARIO = ROOT / "ops_tools" / "scenarios" / "checkout-crashloop.yaml"
ALLOWED = ["checkout", "payments", "staging"]
TOKEN = "relay-token-for-tests"
NOW = 1_800_000_000.0
MCP_HEADERS = {"accept": "application/json, text/event-stream", "mcp-protocol-version": "2025-11-25"}


def fake_backend(token: str | None = "fake-token") -> FakeBackend:
    return FakeBackend(yaml.safe_load(SCENARIO.read_text()), token, clock=lambda: NOW)


@pytest.fixture
def fake() -> FakeBackend:
    return fake_backend()


@pytest.fixture
def client(fake):
    with TestClient(build_app(fake, ALLOWED, TOKEN)) as c:
        yield c


def rpc(client, method: str, params: dict | None = None, token: str | None = TOKEN):
    headers = dict(MCP_HEADERS) | ({"x-fort-relay-token": token} if token is not None else {})
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    return client.post("/mcp", json=body, headers=headers)


def call(client, tool: str, **arguments) -> dict:
    """tools/call; returns the structured result or {"error": "<code>"} for an ops_error."""
    resp = rpc(client, "tools/call", {"name": tool, "arguments": arguments})
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("application/json")
    result = resp.json()["result"]
    if result["isError"]:
        text = result["content"][0]["text"]
        assert text.startswith("ops_error:"), text
        return {"error": text.removeprefix("ops_error:")}
    return result["structuredContent"]

import json
import threading

import httpx
import pytest

ASK_ID = "01jbb3x7k2m9q4r8s6t0v1w2y3"  # the spike fixtures' approval id


def denied(code: str) -> httpx.Response:
    """OpenShell's 403 body as captured in M0 (spike/fixtures/http403/middleware-case-ask.json)."""
    body = {"error": "middleware_denied", "detail": "Request rejected by configured middleware",
            "policy": "relay", "middleware": "fort", "reason_code": code, "layer": "l7", "method": "POST",
            "path": "/tools/ops/mcp", "host": "host.openshell.internal", "port": 7450,
            "binary": "/usr/local/bin/python3.12"}
    return httpx.Response(403, json=body, headers={"connection": "close"})


def result(request_id, value: dict, is_error: bool = False) -> httpx.Response:
    text = [{"type": "text", "text": json.dumps(value)}]
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": request_id,
                                     "result": {"content": text, "structuredContent": value, "isError": is_error}})


class FakeMcp:
    """A relay + ops server: `answers[tool]` is a list of callables (id) -> Response, one per attempt."""

    def __init__(self, answers: dict):
        self.answers = {k: list(v) for k, v in answers.items()}
        self.bodies: dict[str, list[bytes]] = {}
        self.methods: list[str] = []
        self.headers: list[httpx.Headers] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.headers.append(request.headers)
        msg = json.loads(request.content)
        self.methods.append(msg["method"])
        if msg["method"] == "initialize":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2025-11-25"}})
        if msg["method"] == "notifications/initialized":
            return httpx.Response(202)
        if msg["method"] == "tools/list":
            tools = [{"name": n, "description": n, "inputSchema": {"type": "object"}} for n in
                     ("list_deployments", "describe_deployment", "get_logs", "query_metrics",
                      "restart_deployment", "rollback_deployment")]
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": tools}})
        name = msg["params"]["name"]
        self.bodies.setdefault(name, []).append(request.content)
        queue = self.answers.get(name) or [lambda i: result(i, {"ok": True})]
        answer = queue.pop(0) if len(queue) > 1 else queue[0]
        return answer(msg["id"])


@pytest.fixture
def fake_llm():
    import fake_llm as fl

    with open(__file__.rsplit("/", 2)[0] + "/../fake-llm/script.json") as f:
        script = json.load(f)
    server = fl.serve(script, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", script
    server.shutdown()

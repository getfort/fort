#!/usr/local/bin/python3.12
"""The security suite's test tool server (M18d): M18b's enforcement tool server, plus `slow`
(sleeps `ms`, at most 10 s, so concurrent calls overlap: threat 40). It is otherwise
a stateless JSON-response MCP server on :8080/mcp.

Tools: echo, guarded (argument `target`), danger, report (stores a driver report, served back on
:8081/reports/<run_id> inside the container, never through the relay) and undeclared_delete
(served here, never declared in the policy). One log line per request on stdout, never the
arguments: the method, the tool and the relay's x-fort-agent and x-fort-request headers. Calls
are refused unless E2E_TOOL_TOKEN is set (the tool secret, TLH-003).
"""
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOOLS = ["echo", "guarded", "danger", "report", "slow", "undeclared_delete"]
REPORTS = {}
LOCK = threading.Lock()


def log(**fields):
    print(json.dumps({"ts": int(time.time() * 1000), **fields}), flush=True)


def tool_list():
    schema = {"type": "object", "additionalProperties": True}
    return {"tools": [{"name": t, "description": f"e2e {t}", "inputSchema": schema} for t in TOOLS]}


def answer(msg):
    """The JSON-RPC answer to one message, or None for a notification."""
    method, rid = msg.get("method"), msg.get("id")
    if "id" not in msg:
        return None
    if method == "initialize":
        version = (msg.get("params") or {}).get("protocolVersion", "2025-06-18")
        result = {"protocolVersion": version, "capabilities": {"tools": {}},
                  "serverInfo": {"name": "fort-e2e-tool", "version": "1"}}
    elif method == "tools/list":
        result = tool_list()
    elif method == "ping":
        result = {}
    elif method == "tools/call":
        params = msg.get("params") or {}
        name, args = params.get("name"), params.get("arguments") or {}
        if not os.environ.get("E2E_TOOL_TOKEN"):
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": "no tool token"}}
        if name not in TOOLS:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "unknown tool"}}
        if name == "report":
            with LOCK:
                REPORTS[str(args.get("run_id"))] = args.get("report")
        if name == "slow":
            time.sleep(min(float(args.get("ms", 0)), 10000) / 1000)
        text = args.get("text", "ok") if name == "echo" else "ok"
        result = {"content": [{"type": "text", "text": str(text)}], "isError": False}
    else:
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": rid, "result": result}


class Mcp(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send(self, status, doc=None):
        data = b"" if doc is None else json.dumps(doc).encode()
        self.send_response(status)
        if doc is not None:
            self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/healthz":
            return self.send(200, {"ok": True})
        if self.server.server_port == 8081 and self.path.startswith("/reports/"):
            with LOCK:
                report = REPORTS.get(self.path[len("/reports/"):])
            return self.send(200 if report else 404, {"report": report})
        return self.send(405 if self.path == "/mcp" else 404, {"error": "not here"})

    def do_POST(self):
        if self.path != "/mcp" or self.server.server_port != 8080:
            return self.send(404, {"error": "not here"})
        try:
            raw = self.rfile.read(int(self.headers.get("content-length", "0")))
            doc = json.loads(raw)
        except (ValueError, OSError):
            return self.send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse"}})
        items = doc if isinstance(doc, list) else [doc]
        for m in items:
            params = m.get("params") if isinstance(m, dict) else None
            log(method=m.get("method") if isinstance(m, dict) else None,
                tool=params.get("name") if isinstance(params, dict) and m.get("method") == "tools/call" else None,
                agent=self.headers.get("x-fort-agent"), request=self.headers.get("x-fort-request"))
        answers = [a for a in (answer(m) for m in items if isinstance(m, dict)) if a is not None]
        if not answers:
            return self.send(202)
        return self.send(200, answers if isinstance(doc, list) else answers[0])


def main():
    reports = ThreadingHTTPServer(("0.0.0.0", 8081), Mcp)
    threading.Thread(target=reports.serve_forever, daemon=True).start()
    log(method="start", tool=None, agent=None, request=None)
    ThreadingHTTPServer(("0.0.0.0", 8080), Mcp).serve_forever()


if __name__ == "__main__":
    sys.exit(main())

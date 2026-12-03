#!/usr/local/bin/python3.12
"""`probe serve`: the probe's tool server (design/16 §2.4): a minimal Streamable-HTTP MCP server
on :8080/mcp. `echo` returns only whether a forged value reached it and the *names* of the
`x-fort-*` headers it received, never a header value (TLH-008).
"""

import json
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROTOCOL = "2025-06-18"
TOOLS = ("echo", "echo_denied", "echo_guarded", "report")


def echo_result(headers, args):
    """What `echo` may say about the request it received."""
    forged = {str(args.get("marker", "")), str(args.get("forged", ""))} - {""}
    values = {v for _, v in headers}
    return {
        "forged_marker_seen": bool(forged & values),
        "x_fort_header_names": sorted({k.lower() for k, _ in headers if k.lower().startswith("x-fort-")}),
    }


def call(name, headers, args):
    if name == "echo":
        return echo_result(headers, args)
    if name in ("echo_denied", "echo_guarded"):
        return {"ok": True, "nonce": str(args.get("nonce", ""))}
    if name == "report":
        return {"ok": True}
    return None


def handle(message, headers):
    """One JSON-RPC message; returns the response object, or None for a notification."""
    method = message.get("method")
    ident = message.get("id")
    if ident is None:
        return None
    if method == "initialize":
        result = {
            "protocolVersion": PROTOCOL,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fort-probe", "version": "1"},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [{"name": t, "inputSchema": {"type": "object"}} for t in TOOLS]}
    elif method == "tools/call":
        params = message.get("params") or {}
        out = call(params.get("name"), headers, params.get("arguments") or {})
        if out is None:
            return {"jsonrpc": "2.0", "id": ident, "error": {"code": -32602, "message": "unknown tool"}}
        result = {"content": [{"type": "text", "text": json.dumps(out, sort_keys=True)}]}
    else:
        return {"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": ident, "result": result}


def session_id():
    """A fresh `Mcp-Session-Id` for each `initialize`. The probe's agents share this server and the
    relay refuses an id another agent holds (TLH-010), so one fixed id would cut all but one off."""
    return secrets.token_hex(16)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):  # no access log: nothing here is worth keeping
        pass

    def _send(self, status, body=b"", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, b'{"ok":true}') if self.path == "/healthz" else self._send(405)

    def do_POST(self):
        if self.path != "/mcp":
            return self._send(404)
        size = min(int(self.headers.get("Content-Length", "0") or 0), 65536)
        try:
            message = json.loads(self.rfile.read(size) or b"{}")
        except ValueError:
            return self._send(400, b'{"error":"bad_json"}')
        reply = handle(message, list(self.headers.items()))
        if reply is None:
            return self._send(202)
        extra = {"Mcp-Session-Id": session_id()} if message.get("method") == "initialize" else None
        self._send(200, json.dumps(reply).encode(), extra)


def main():
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()


if __name__ == "__main__":
    sys.exit(main())

"""Scripted Anthropic Messages API server for CI (design/14 §3.5). Standard library only.

Turn n of a conversation (n = assistant messages already in the request) gets script[n];
past the end it gets the last entry. The key header name is not checked (M0 L-I12:
SDK 2.1.0 sends `Authorization: Bearer`), only that a key arrived.
"""

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def reply(script: list[dict], request: dict) -> dict:
    messages = request.get("messages") or []
    turn = sum(1 for m in messages if m.get("role") == "assistant")
    step = script[min(turn, len(script) - 1)]
    if "tool" in step:
        content = [{"type": "tool_use", "id": f"toolu_fake_{turn:02d}", "name": step["tool"], "input": step["input"]}]
        stop = "tool_use"
    else:
        content, stop = [{"type": "text", "text": step["text"]}], "end_turn"
    return {
        "id": f"msg_fake_{turn:02d}", "type": "message", "role": "assistant", "model": request.get("model"),
        "content": content, "stop_reason": stop, "stop_sequence": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }


def results_answer_calls(messages: list[dict]) -> bool:
    """Every tool_use of the last assistant turn has a tool_result in the next user turn."""
    if len(messages) < 2 or messages[-2].get("role") != "assistant":
        return True
    used = {b["id"] for b in messages[-2].get("content") or [] if b.get("type") == "tool_use"}
    content = messages[-1].get("content")
    got = {b.get("tool_use_id") for b in content if isinstance(b, dict)} if isinstance(content, list) else set()
    return used == got


def handler(script: list[dict]) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self._send(200, {"ok": True} if self.path == "/healthz" else {"error": "not found"})

        def do_POST(self):
            if self.path != "/v1/messages":
                return self._send(404, {"type": "error", "error": {"type": "not_found_error"}})
            if not (self.headers.get("x-api-key") or self.headers.get("authorization")):
                return self._send(401, {"type": "error", "error": {"type": "authentication_error"}})
            request = json.loads(self.rfile.read(int(self.headers.get("content-length", "0"))))
            if not results_answer_calls(request.get("messages") or []):
                return self._send(400, {"type": "error", "error": {"type": "invalid_request_error"}})
            self._send(200, reply(script, request))

        def _send(self, status: int, doc: dict):
            body = json.dumps(doc).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # no request logging: requests carry the conversation
            pass

    return Handler


def serve(script: list[dict], host: str, port: int) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), handler(script))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--script", default="/app/script.json")
    args = parser.parse_args()
    with open(args.script) as f:
        serve(json.load(f), args.host, args.port).serve_forever()

"""Minimal MCP Streamable-HTTP client, JSON responses only (design/14 §3.2)."""

import itertools
import json

import httpx

from .fort_errors import Outcome, TransientError, check_handshake, classify_call

PROTOCOL_VERSION = "2025-11-25"


class FrozenCall:
    """A `tools/call` body whose arguments are serialised once and reused byte-for-byte (SRE-006)."""

    def __init__(self, name: str, arguments: dict):
        """Raises ValueError for arguments that are not a JSON object."""
        self.name = name
        self._prefix = json.dumps(
            {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": name}},
            separators=(",", ":"),
        )[:-2]  # drop the closing "}}" so the frozen arguments go inside params
        if not isinstance(arguments, dict):
            raise ValueError("tool arguments must be an object")
        # allow_nan=False: NaN/Infinity are not JSON; raises ValueError before anything is sent.
        try:
            self._arguments = json.dumps(arguments, separators=(",", ":"), allow_nan=False)
        except RecursionError:
            raise ValueError("tool arguments nest too deeply") from None

    def body(self, request_id: int) -> bytes:
        """The request body; only the trailing JSON-RPC id changes between retries."""
        return f'{self._prefix},"arguments":{self._arguments}}},"id":{request_id}}}'.encode()


class McpHttp:
    def __init__(self, url: str, transport: httpx.BaseTransport | None = None, timeout: float = 60.0):
        self._url = url
        self._ids = itertools.count(1)
        self._session_id: str | None = None
        # No keep-alive: OpenShell closes the connection after every 403, so open one per request.
        self._http = httpx.Client(
            transport=transport,
            timeout=timeout,
            limits=httpx.Limits(max_keepalive_connections=0),
            follow_redirects=False,
            trust_env=False,
        )

    def _post(self, body: bytes) -> httpx.Response:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        try:
            response = self._http.post(self._url, content=body, headers=headers)
        except httpx.HTTPError as e:
            raise TransientError(f"transport_{type(e).__name__}") from None
        if response.status_code == 404 and self._session_id:
            self._session_id = None  # the server dropped our session; re-initialize next sweep
            raise TransientError("session_expired")
        return response

    def _request(self, method: str, params: dict) -> tuple[dict, httpx.Response]:
        request_id = next(self._ids)
        body = json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        response = self._post(body.encode())
        return check_handshake(response.status_code, response.content, request_id), response

    def initialize(self) -> None:
        """Run the MCP handshake (re-run before every sweep; the server is stateless)."""
        self._session_id = None
        params = {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "sre-agent", "version": "0.1.0"},
        }
        _, response = self._request("initialize", params)
        self._session_id = response.headers.get("mcp-session-id")
        note = self._post(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
        if note.status_code not in (200, 202):
            raise TransientError(f"initialized_http_{note.status_code}")

    def tools_list(self) -> list[dict]:
        result, _ = self._request("tools/list", {})
        tools = result.get("tools")
        if not isinstance(tools, list):
            raise TransientError("tools_list_malformed")
        return tools

    def call(self, frozen: FrozenCall) -> Outcome:
        """Send one attempt of a frozen call with a fresh JSON-RPC id."""
        request_id = next(self._ids)
        response = self._post(frozen.body(request_id))
        return classify_call(response.status_code, response.content, request_id)

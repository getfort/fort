"""MCP server for the ops tools: stateless JSON-response Streamable HTTP on `/mcp` (design/14 §2.3).

Guards that hold independently of Fort policy (SRE-004): every HTTP request must carry
`x-fort-relay-token` equal to `FORT_RELAY_TOKEN`, or it gets 401; every tool call must name a
namespace in `OPS_ALLOWED_NAMESPACES`, or it gets `ops_error:namespace_not_allowed`.
"""

import contextlib
import hmac
import json
import logging
import re
import time
from collections.abc import Iterable
from typing import Any

import jsonschema
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from .backend import Backend, OpsError
from .tools import BY_NAME, TOOLS

log = logging.getLogger("ops_tools")

RELAY_TOKEN_HEADER = b"x-fort-relay-token"
_LABEL = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")
_LABEL_ARGS = ("namespace", "deployment", "name")
_VALIDATORS = {tool.name: jsonschema.Draft202012Validator(tool.inputSchema) for tool in TOOLS}


def is_dns_label(value: object) -> bool:
    return isinstance(value, str) and _LABEL.fullmatch(value) is not None


class RelayTokenMiddleware:
    """Rejects any HTTP request whose relay token is missing or wrong (constant-time compare)."""

    def __init__(self, app: ASGIApp, token: str):
        self.app = app
        self.token = token.encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "lifespan":  # http and websocket alike
            presented = dict(scope["headers"]).get(RELAY_TOKEN_HEADER, b"")
            if not hmac.compare_digest(presented, self.token):
                _log("warning", "relay_token_rejected", path=scope.get("path", ""))
                if scope["type"] == "http":
                    await JSONResponse({"error": "relay_token_invalid"}, status_code=401)(scope, receive, send)
                else:
                    await send({"type": "websocket.close", "code": 1008})
                return
        await self.app(scope, receive, send)


def _clean(value: str | None) -> str:
    """A header value safe to log: printable ASCII only, at most 128 characters."""
    return "".join(c for c in (value or "")[:128] if 32 <= ord(c) < 127)


def _log(level: str, msg: str, **fields: Any) -> None:
    getattr(log, level)(json.dumps({"level": level, "msg": msg, **fields}, sort_keys=True))


def _normalise(tool: types.Tool, arguments: dict[str, Any]) -> dict[str, Any]:
    """Validated arguments with schema defaults applied and integers as `int`."""
    try:
        _VALIDATORS[tool.name].validate(arguments)
    except jsonschema.ValidationError:
        raise OpsError("invalid_arguments") from None
    # Python's `$` also matches before a trailing newline; JSON Schema's (ECMA-262) does not.
    if not all(is_dns_label(arguments[k]) for k in _LABEL_ARGS if k in arguments):
        raise OpsError("invalid_arguments")
    args = {}
    for key, prop in tool.inputSchema["properties"].items():
        value = arguments.get(key, prop.get("default"))
        args[key] = int(value) if prop["type"] == "integer" and value is not None else value
    return args


def _result(payload: dict[str, Any]) -> types.CallToolResult:
    text = types.TextContent(type="text", text=json.dumps(payload))
    return types.CallToolResult(content=[text], structuredContent=payload, isError=False)


def _error(code: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=f"ops_error:{code}")], isError=True)


def build_mcp_server(backend: Backend, allowed_namespaces: Iterable[str]) -> Server:
    allowed = frozenset(allowed_namespaces)
    server: Server = Server("ops-tools")

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return TOOLS

    # Validation is ours (`ops_error:invalid_arguments`), so the SDK's own check is off.
    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        started = time.monotonic()
        outcome, args = "ok", {}
        try:
            tool = BY_NAME.get(name)
            if tool is None:
                raise OpsError("unknown_tool")
            args = _normalise(tool, arguments)
            if args["namespace"] not in allowed:
                raise OpsError("namespace_not_allowed")
            return _result(await getattr(backend, name)(**args))
        except OpsError as err:
            outcome = err.code
            return _error(err.code)
        except Exception as err:  # never echo backend errors to the caller
            outcome = "backend_error"
            _log("error", "backend_failed", tool=name, error=type(err).__name__)
            return _error("backend_error")
        finally:
            headers = _request_headers(server)
            _log(
                "info",
                "tool_call",
                tool=name if name in BY_NAME else "<unknown>",
                namespace=args.get("namespace"),
                name=args.get("name") or args.get("deployment"),
                agent=_clean(headers.get("x-fort-agent")),
                request=_clean(headers.get("x-fort-request")),
                outcome=outcome,
                ms=round((time.monotonic() - started) * 1000),
            )

    return server


def _request_headers(server: Server) -> dict[str, str]:
    try:
        request = server.request_context.request
    except LookupError:
        return {}
    return dict(request.headers) if isinstance(request, Request) else {}


class _MCPEndpoint:
    def __init__(self, manager: StreamableHTTPSessionManager):
        self.manager = manager

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.manager.handle_request(scope, receive, send)


def build_app(backend: Backend, allowed_namespaces: Iterable[str], relay_token: str) -> Starlette:
    if len(relay_token.strip()) < 16:
        raise ValueError("FORT_RELAY_TOKEN must be set (at least 16 characters)")
    manager = StreamableHTTPSessionManager(
        build_mcp_server(backend, allowed_namespaces), json_response=True, stateless=True
    )

    async def healthz(_: Request) -> JSONResponse:
        try:
            ok = await backend.healthy()
        except Exception:
            ok = False
        return JSONResponse({"status": "ok" if ok else "unavailable"}, status_code=200 if ok else 503)

    @contextlib.asynccontextmanager
    async def lifespan(_: Starlette):
        async with manager.run():
            yield

    app = Starlette(
        routes=[Route("/mcp", endpoint=_MCPEndpoint(manager)), Route("/healthz", healthz, methods=["GET"])],
        lifespan=lifespan,
    )
    app.add_middleware(RelayTokenMiddleware, token=relay_token)
    return app

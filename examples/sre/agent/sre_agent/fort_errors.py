"""Classify relay responses: OpenShell 403 bodies, Fort reason codes (design/14 §3.2).

Fail closed: anything this module does not recognise is never a tool result the agent
acts on as success; it is a deny, a transient error or a stop.
"""

import json
import re
from dataclasses import dataclass

# design/02 §8.1 (ENF-010); approval ids are lowercase Crockford ULIDs (design/03 §3.17).
REASON_CODE = re.compile(r"^arc_(deny|ask|stop|fail)_[a-z0-9_]{1,55}$")
ULID = r"[0-7][0-9a-hjkmnp-tv-z]{25}"
ASK = re.compile(rf"^arc_ask_({ULID})$")
DECLINED = re.compile(rf"^arc_deny_declined_({ULID})$")
RELAY_ERROR = re.compile(r"^relay_[a-z0-9_]{1,58}$")  # design/10; anything else is not logged
HANDSHAKE_DENIED = -32050  # ENF-024: the gate's answer to a denied initialize / tools/list


class StopSignal(Exception):
    """An `arc_stop_*` code: the agent or all agents were stopped."""


class TransientError(Exception):
    """Fort, the relay or the tool server is unavailable; retry with backoff."""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


class ConfigError(Exception):
    """The gate refused the handshake for a reason a retry cannot fix (exit non-zero)."""


@dataclass(frozen=True)
class Outcome:
    """One `tools/call` answer: `kind` is result, ask, error or fail."""

    kind: str
    result: dict | None = None  # kind == "result": the JSON-RPC result
    approval_id: str | None = None  # kind == "ask"
    message: str = ""  # kind == "error" / "fail": text for the model's tool_result


def _json(body: bytes) -> dict:
    try:
        value = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def classify_call(status: int, body: bytes, request_id: int) -> Outcome:
    """Map the answer to one `tools/call` request; raises StopSignal or TransientError."""
    doc = _json(body)
    if status == 200:
        if type(doc.get("id")) is not int or doc["id"] != request_id:
            raise TransientError("jsonrpc_id_mismatch")
        if isinstance(doc.get("result"), dict):
            return Outcome("result", result=doc["result"])
        error = doc.get("error")
        if isinstance(error, dict):
            return Outcome("error", message=f"Tool error: {str(error.get('message'))[:500]}")
        raise TransientError("jsonrpc_malformed")
    if status == 403 and doc.get("error") == "middleware_denied":
        return _reason(doc.get("reason_code"))
    if status == 403 and doc.get("error") == "policy_denied":
        return _denied("runtime_policy")
    if isinstance(doc.get("error"), str) and doc["error"].startswith("relay_"):
        raise TransientError(doc["error"] if RELAY_ERROR.match(doc["error"]) else "relay_unknown")
    raise TransientError(f"http_{status}")


def _reason(code: object) -> Outcome:
    if not isinstance(code, str) or not REASON_CODE.match(code):
        return _denied("unspecified")  # middleware_denied without a valid code is still a deny
    if code.startswith("arc_stop_"):
        raise StopSignal(code)
    if m := ASK.match(code):
        return Outcome("ask", approval_id=m.group(1))
    if code.startswith("arc_ask_"):
        return _denied("unspecified")
    if code.startswith("arc_fail_"):
        return Outcome("fail", message=f"Fort Warden: platform unavailable ({code}), retry later.")
    if DECLINED.match(code):
        return Outcome(
            "error",
            message="Fort Warden: a human declined this call. Choose another plan; do not retry it.",
        )
    return _denied(code.removeprefix("arc_deny_"))


def _denied(reason: str) -> Outcome:
    return Outcome(
        "error",
        message=f"Fort Warden: denied by policy ({reason}). Do not retry this call or variants of it.",
    )


def check_handshake(status: int, body: bytes, request_id: int) -> dict:
    """Return the JSON-RPC message answering `initialize` / `tools/list`, or raise."""
    doc = _json(body)
    if status != 200:
        raise TransientError(f"handshake_http_{status}")
    error = doc.get("error")
    if isinstance(error, dict):
        data = error.get("data") if isinstance(error.get("data"), dict) else {}
        code = data.get("reason_code")
        if error.get("code") == HANDSHAKE_DENIED and isinstance(code, str) and REASON_CODE.match(code):
            if code.startswith("arc_stop_"):
                raise StopSignal(code)
            if code.startswith("arc_fail_") or code == "arc_deny_sandbox_unknown":
                raise TransientError(code)
            raise ConfigError(code)
        raise TransientError("handshake_jsonrpc_error")
    if type(doc.get("id")) is not int or doc["id"] != request_id or not isinstance(doc.get("result"), dict):
        raise TransientError("handshake_malformed")
    return doc["result"]

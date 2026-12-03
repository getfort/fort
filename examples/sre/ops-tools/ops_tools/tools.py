"""The six ops tools and their input schemas (design/14 §2.3, SRE-003).

No tool deletes or scales. Every schema is closed (`additionalProperties: false`) and every
string is bounded; the server validates arguments against these schemas before any backend call.
"""

from mcp import types

DNS_LABEL = {"type": "string", "pattern": "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"}
REASON = {"type": "string", "minLength": 10, "maxLength": 500}
METRICS = ["cpu_cores", "memory_bytes", "restarts", "error_rate", "latency_p99_ms", "request_rate"]


def _int(lo: int, hi: int | None = None, default: int | None = None) -> dict:
    schema: dict = {"type": "integer", "minimum": lo}
    if hi is not None:
        schema["maximum"] = hi
    if default is not None:
        schema["default"] = default
    return schema


def _obj(required: list[str], **props: dict) -> dict:
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


def _tool(name: str, description: str, schema: dict) -> types.Tool:
    return types.Tool(name=name, description=description, inputSchema=schema)


TOOLS: list[types.Tool] = [
    _tool(
        "get_logs",
        "Recent log lines from the pods of a deployment.",
        _obj(
            ["namespace", "deployment"],
            namespace=DNS_LABEL,
            deployment=DNS_LABEL,
            since_minutes=_int(1, 120, 30),
            max_lines=_int(1, 500, 200),
            contains={"type": "string", "maxLength": 100},
        ),
    ),
    _tool(
        "query_metrics",
        "A named metric for a deployment over a time window.",
        _obj(
            ["namespace", "deployment", "metric"],
            namespace=DNS_LABEL,
            deployment=DNS_LABEL,
            metric={"type": "string", "enum": METRICS},
            window_minutes=_int(5, 1440, 60),
            step_seconds=_int(15, 3600, 60),
        ),
    ),
    _tool(
        "list_deployments",
        "Deployments in a namespace with health summary.",
        _obj(["namespace"], namespace=DNS_LABEL),
    ),
    _tool(
        "describe_deployment",
        "Spec summary, conditions, recent events and revision history.",
        _obj(["namespace", "name"], namespace=DNS_LABEL, name=DNS_LABEL),
    ),
    _tool(
        "restart_deployment",
        "Rolling restart (sets the restartedAt annotation on the pod template).",
        _obj(["namespace", "name", "reason"], namespace=DNS_LABEL, name=DNS_LABEL, reason=REASON),
    ),
    _tool(
        "rollback_deployment",
        "Roll back to a previous revision's pod template.",
        _obj(
            ["namespace", "name", "to_revision", "reason"],
            namespace=DNS_LABEL,
            name=DNS_LABEL,
            to_revision=_int(1, 2**31 - 1),
            reason=REASON,
        ),
    ),
]

BY_NAME = {tool.name: tool for tool in TOOLS}

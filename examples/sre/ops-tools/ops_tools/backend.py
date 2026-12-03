"""The backend interface shared by the real (Kubernetes) and fake cluster backends.

Arguments reach a backend already validated against the tool schema, with defaults applied and
the namespace checked against `OPS_ALLOWED_NAMESPACES` (server.py).
"""

from datetime import UTC, datetime
from typing import Any, Protocol


class OpsError(Exception):
    """A refusal the caller sees as `ops_error:<code>` (an MCP tool error, never an HTTP error)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class Backend(Protocol):
    async def healthy(self) -> bool: ...

    async def get_logs(
        self, namespace: str, deployment: str, since_minutes: int, max_lines: int, contains: str | None
    ) -> dict[str, Any]: ...

    async def query_metrics(
        self, namespace: str, deployment: str, metric: str, window_minutes: int, step_seconds: int
    ) -> dict[str, Any]: ...

    async def list_deployments(self, namespace: str) -> dict[str, Any]: ...

    async def describe_deployment(self, namespace: str, name: str) -> dict[str, Any]: ...

    async def restart_deployment(self, namespace: str, name: str, reason: str) -> dict[str, Any]: ...

    async def rollback_deployment(self, namespace: str, name: str, to_revision: int, reason: str) -> dict[str, Any]: ...


METRIC_UNITS = {
    "cpu_cores": "cores",
    "memory_bytes": "bytes",
    "restarts": "count",
    "error_rate": "ratio",
    "latency_p99_ms": "ms",
    "request_rate": "requests/s",
}
MAX_EVENTS = 50
MAX_LINE_BYTES = 2048


def rfc3339(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(epoch_seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def clip_line(line: str) -> str:
    """Bounds one log line to 2 KiB of UTF-8 (design/14 §2.3)."""
    raw = line.encode()
    return line if len(raw) <= MAX_LINE_BYTES else raw[:MAX_LINE_BYTES].decode(errors="ignore")

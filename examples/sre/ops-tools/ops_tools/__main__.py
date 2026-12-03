"""Entrypoint: read the environment (design/14 §2.3), build the backend, serve on :8080.

Invalid configuration exits with status 2 before anything listens.
"""

import logging
import os
import sys

import uvicorn

from .server import build_app, is_dns_label


def allowed_namespaces(raw: str) -> list[str]:
    names = [n.strip() for n in raw.split(",") if n.strip()]
    if not names or not all(is_dns_label(n) for n in names):
        raise ValueError("OPS_ALLOWED_NAMESPACES must be a comma-separated list of DNS labels")
    return names


def _ours_or_server_error(record: logging.LogRecord) -> bool:
    return record.name.startswith("ops_tools") or (
        record.name.startswith("uvicorn") and record.levelno >= logging.ERROR
    )


def configure_logging() -> None:
    """Only our own JSON lines reach stdout (design/14 §2.3: no argument values beyond namespace and
    name). httpx logs query URLs and the SDK logs raw tool names and validation errors with argument
    values (some via the root logger), so every other record is dropped at the handler."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler.addFilter(_ours_or_server_error)
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)


def main() -> int:
    configure_logging()
    env = os.environ
    try:
        namespaces = allowed_namespaces(env.get("OPS_ALLOWED_NAMESPACES", ""))
        kind = env.get("OPS_BACKEND", "")
        if kind == "fake":
            from .backend_fake import FakeBackend

            backend = FakeBackend.from_env(env)
        elif kind == "kubernetes":
            from .backend_k8s import KubernetesBackend

            backend = KubernetesBackend.from_env(env, namespaces)
        else:
            raise ValueError("OPS_BACKEND must be 'kubernetes' or 'fake'")
        app = build_app(backend, namespaces, env.get("FORT_RELAY_TOKEN", ""))
    except Exception as err:  # bad env or scenario file: exit 2 before listening (design/14 §4)
        print(f"ops-tools: invalid configuration: {type(err).__name__}: {err}", file=sys.stderr)
        return 2
    uvicorn.run(app, host="0.0.0.0", port=8080, access_log=False, server_header=False, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())

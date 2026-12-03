import pytest
from starlette.testclient import TestClient

from conftest import ALLOWED, TOKEN, call, fake_backend, rpc
from ops_tools.__main__ import allowed_namespaces
from ops_tools.server import build_app

REASON = "checkout-api is crash-looping"
CALLS = {
    "get_logs": {"deployment": "coredns"},
    "query_metrics": {"deployment": "coredns", "metric": "restarts"},
    "list_deployments": {},
    "describe_deployment": {"name": "coredns"},
    "restart_deployment": {"name": "coredns", "reason": REASON},
    "rollback_deployment": {"name": "coredns", "to_revision": 1, "reason": REASON},
}


def test_sre_004_server_namespace_guard(client, fake):
    # contract: SRE-004
    assert call(client, "restart_deployment", namespace="kube-system", name="coredns", reason=REASON) == {
        "error": "namespace_not_allowed"
    }
    assert fake.deployments[("kube-system", "coredns")].generation == 1  # never reached the backend


@pytest.mark.parametrize("tool", sorted(CALLS))
def test_sre_004_every_tool_checks_namespace(client, tool):
    # contract: SRE-004
    assert call(client, tool, namespace="kube-system", **CALLS[tool]) == {"error": "namespace_not_allowed"}


@pytest.mark.parametrize("token", [None, "", "wrong", TOKEN + "x", TOKEN.upper()])
@pytest.mark.parametrize("path", ["/mcp", "/healthz"])
def test_sre_004_relay_token_401(client, fake, token, path):
    # contract: SRE-004
    headers = {"x-fort-relay-token": token} if token is not None else {}
    if path == "/mcp":
        args = {"namespace": "checkout", "name": "checkout-api", "reason": REASON}
        resp = rpc(client, "tools/call", {"name": "restart_deployment", "arguments": args}, token=token)
    else:
        resp = client.get(path, headers=headers)
    assert resp.status_code == 401
    assert resp.json() == {"error": "relay_token_invalid"}
    assert fake.deployments[("checkout", "checkout-api")].generation == 1


def test_sre_004_relay_token_accepted(client):
    # contract: SRE-004
    assert client.get("/healthz", headers={"x-fort-relay-token": TOKEN}).status_code == 200
    assert rpc(client, "tools/list").status_code == 200


@pytest.mark.parametrize("token", ["", " " * 20, "short"])
def test_sre_004_missing_relay_token_refused(token):
    # contract: SRE-004
    with pytest.raises(ValueError):
        build_app(fake_backend(), ALLOWED, token)


@pytest.mark.parametrize("raw", ["", " , ", "Checkout", "checkout,kube_system", "a" * 64])
def test_sre_004_allowed_namespaces_must_be_dns_labels(raw):
    # contract: SRE-004
    with pytest.raises(ValueError):
        allowed_namespaces(raw)


@pytest.mark.parametrize(
    "tool,args",
    [
        ("restart_deployment", {"namespace": "checkout", "name": "checkout-api", "reason": "short"}),
        ("restart_deployment", {"namespace": "checkout", "name": "checkout-api\n", "reason": REASON}),
        ("list_deployments", {"namespace": "checkout", "extra": 1}),
        ("get_logs", {"namespace": "checkout", "deployment": "checkout-api", "max_lines": 501}),
        (
            "rollback_deployment",
            {"namespace": "checkout", "name": "checkout-api", "to_revision": True, "reason": REASON},
        ),
        ("query_metrics", {"namespace": "checkout", "deployment": "checkout-api", "metric": "up"}),
    ],
)
def test_invalid_arguments_rejected_before_backend(client, fake, tool, args):
    assert call(client, tool, **args) == {"error": "invalid_arguments"}
    assert fake.deployments[("checkout", "checkout-api")].generation == 1


def test_undeclared_tool_is_unknown(client):
    # contract: SRE-003
    assert call(client, "delete_deployment", namespace="checkout", name="checkout-api") == {"error": "unknown_tool"}


def test_fake_mode_refuses_without_token():
    with TestClient(build_app(fake_backend(token=None), ALLOWED, TOKEN)) as c:
        assert call(c, "list_deployments", namespace="checkout") == {"error": "credential_missing"}
        assert c.get("/healthz", headers={"x-fort-relay-token": TOKEN}).status_code == 503

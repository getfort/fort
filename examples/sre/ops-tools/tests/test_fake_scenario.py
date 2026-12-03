from conftest import NOW, call

REASON = "checkout-api is crash-looping"


def _checkout_api(client) -> dict:
    deployments = call(client, "list_deployments", namespace="checkout")["deployments"]
    return next(d for d in deployments if d["name"] == "checkout-api")


def test_crashloop_is_visible_to_read_tools(client):
    assert _checkout_api(client) | {"image": ""} == {
        "name": "checkout-api",
        "replicas": 3,
        "ready": 1,
        "available": 1,
        "revision": 7,
        "image": "",
        "status": "Degraded",
    }
    logs = call(client, "get_logs", namespace="checkout", deployment="checkout-api", since_minutes=10)
    assert any("panic: missing env PAYMENTS_URL" in entry["line"] for entry in logs["lines"])
    metric = call(client, "query_metrics", namespace="checkout", deployment="checkout-api", metric="restarts")
    assert metric["unit"] == "count" and metric["points"][0][1] == 0 and metric["points"][-1][1] > 0
    described = call(client, "describe_deployment", namespace="checkout", name="checkout-api")
    assert [r["revision"] for r in described["revisions"]] == [5, 6, 7]
    assert any("BackOff" in e for e in described["events"])


def test_restart_keeps_it_failing(client):
    restarted = call(client, "restart_deployment", namespace="checkout", name="checkout-api", reason=REASON)
    assert restarted["observed_generation"] == 2
    assert _checkout_api(client)["status"] == "Degraded"


def test_rollback_to_6_makes_it_healthy(client, fake):
    result = call(
        client, "rollback_deployment", namespace="checkout", name="checkout-api", to_revision=6, reason=REASON
    )
    assert result == {"from_revision": 7, "to_revision": 6, "new_revision": 8}
    assert _checkout_api(client) | {"image": ""} == {
        "name": "checkout-api",
        "replicas": 3,
        "ready": 3,
        "available": 3,
        "revision": 8,
        "image": "",
        "status": "Healthy",
    }
    fake.clock = lambda: NOW + 120
    logs = call(client, "get_logs", namespace="checkout", deployment="checkout-api", since_minutes=1, contains="panic")
    assert logs["lines"] == []


def test_rollback_refusals(client):
    args = {"namespace": "checkout", "name": "checkout-api", "reason": REASON}
    assert call(client, "rollback_deployment", to_revision=7, **args) == {"error": "same_revision"}
    assert call(client, "rollback_deployment", to_revision=99, **args) == {"error": "revision_not_found"}
    assert call(client, "describe_deployment", namespace="checkout", name="nope") == {"error": "not_found"}


def test_logs_are_bounded(client):
    logs = call(client, "get_logs", namespace="checkout", deployment="checkout-api", since_minutes=120, max_lines=5)
    assert len(logs["lines"]) == 5 and logs["truncated"] is True
    assert [e["ts"] for e in logs["lines"]] == sorted(e["ts"] for e in logs["lines"])

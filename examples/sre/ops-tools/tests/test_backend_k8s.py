import asyncio
import json

import httpx
import pytest

from ops_tools.backend import OpsError
from ops_tools.backend_k8s import KubernetesBackend

APPS = "/apis/apps/v1/namespaces/checkout"
DEP = {
    "metadata": {
        "name": "checkout-api",
        "uid": "u1",
        "resourceVersion": "41",
        "generation": 9,
        "annotations": {"deployment.kubernetes.io/revision": "7"},
    },
    "spec": {"replicas": 3, "template": {"spec": {"containers": [{"image": "checkout-api:1.42.0"}]}}},
    "status": {"replicas": 3, "updatedReplicas": 3, "readyReplicas": 1, "availableReplicas": 1},
}


def _rs(revision: int, image: str) -> dict:
    template = {
        "metadata": {"labels": {"app": "checkout-api", "pod-template-hash": "abc12"}},
        "spec": {"containers": [{"image": image}]},
    }
    return {
        "metadata": {
            "ownerReferences": [{"uid": "u1"}],
            "creationTimestamp": "2027-01-14T08:00:00Z",
            "annotations": {"deployment.kubernetes.io/revision": str(revision)},
        },
        "spec": {"template": template},
    }


def _backend(handler) -> tuple[KubernetesBackend, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    def client(base: str) -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url=base, transport=httpx.MockTransport(record))

    return KubernetesBackend(client("https://k8s"), client("http://prom"), client("http://loki"), "checkout"), seen


def _cluster(request: httpx.Request) -> httpx.Response:
    if request.url.path == f"{APPS}/deployments/checkout-api":
        return httpx.Response(200, json=DEP)
    if request.url.path == f"{APPS}/replicasets":
        return httpx.Response(200, json={"items": [_rs(6, "checkout-api:1.41.2"), _rs(7, "checkout-api:1.42.0")]})
    return httpx.Response(404, json={"message": "secret upstream detail"})


def test_rollback_patches_the_old_template_with_a_concurrency_test():
    backend, seen = _backend(_cluster)
    result = asyncio.run(backend.rollback_deployment("checkout", "checkout-api", 6, "bad image in rev 7"))
    assert result == {"from_revision": 7, "to_revision": 6, "new_revision": 8}
    patch = seen[-1]
    assert patch.method == "PATCH" and patch.headers["content-type"] == "application/json-patch+json"
    assert json.loads(patch.content) == [
        {"op": "test", "path": "/metadata/resourceVersion", "value": "41"},
        {
            "op": "replace",
            "path": "/spec/template",
            "value": {
                "metadata": {"labels": {"app": "checkout-api"}},
                "spec": {"containers": [{"image": "checkout-api:1.41.2"}]},
            },
        },
    ]


@pytest.mark.parametrize("revision,code", [(7, "same_revision"), (3, "revision_not_found")])
def test_rollback_refusals_send_no_patch(revision, code):
    backend, seen = _backend(_cluster)
    with pytest.raises(OpsError) as err:
        asyncio.run(backend.rollback_deployment("checkout", "checkout-api", revision, "bad image in rev 7"))
    assert err.value.code == code and all(r.method == "GET" for r in seen)


def test_restart_sets_restarted_at_annotation():
    backend, seen = _backend(lambda r: httpx.Response(200, json=DEP))
    result = asyncio.run(backend.restart_deployment("checkout", "checkout-api", "crash-looping pods"))
    body = json.loads(seen[0].content)
    assert seen[0].headers["content-type"] == "application/strategic-merge-patch+json"
    assert (
        body["spec"]["template"]["metadata"]["annotations"]["kubectl.kubernetes.io/restartedAt"]
        == result["restarted_at"]
    )
    assert result["observed_generation"] == 9


@pytest.mark.parametrize("status", [302, 307, 500])
def test_non_2xx_patch_is_never_success(status):
    backend, _ = _backend(
        lambda r: httpx.Response(200, json=DEP) if r.method == "GET" else httpx.Response(status, json={})
    )
    with pytest.raises(OpsError):
        asyncio.run(backend.restart_deployment("checkout", "checkout-api", "crash-looping pods"))


def test_list_deployments_maps_status():
    backend, _ = _backend(lambda r: httpx.Response(200, json={"items": [DEP]}))
    [summary] = asyncio.run(backend.list_deployments("checkout"))["deployments"]
    assert summary == {
        "name": "checkout-api",
        "replicas": 3,
        "ready": 1,
        "available": 1,
        "revision": 7,
        "image": "checkout-api:1.42.0",
        "status": "Degraded",
    }


def test_upstream_errors_become_codes_without_detail():
    backend, _ = _backend(_cluster)
    with pytest.raises(OpsError) as err:
        asyncio.run(backend.describe_deployment("checkout", "missing"))
    assert str(err.value) == "not_found"


def test_logql_and_promql_are_fixed_templates():
    backend, seen = _backend(lambda r: httpx.Response(200, json={"data": {"result": []}}))
    asyncio.run(backend.get_logs("checkout", "checkout-api", 30, 200, 'x"} or {job=~".+'))
    asyncio.run(backend.query_metrics("checkout", "checkout-api", "restarts", 60, 60))
    logql, promql = (r.url.params["query"] for r in seen)
    h = "[bcdfghjklmnpqrstvwxz2456789]"
    selector = f'namespace="checkout",pod=~"checkout-api-{h}{{5,10}}-{h}{{5}}"'
    assert logql == "{" + selector + '} |= "x\\"} or {job=~\\".+"'
    assert promql == "sum(increase(kube_pod_container_status_restarts_total{" + selector + "}[5m]))"
    assert seen[0].url.params["limit"] == "201"

"""Real backend: the Kubernetes API (deployments), Prometheus (metrics) and Loki (logs).

Every query is a fixed template filled with validated DNS labels; the agent never supplies
PromQL, LogQL or API paths. Upstream error bodies never reach the caller (`ops_error:<code>`).
The RBAC this needs is `k8s/rbac.yaml`: read on workloads, `patch` on deployments, nothing else.
"""

import copy
import json
import re
import ssl
import time
from collections.abc import Mapping
from datetime import datetime
from typing import Any

import httpx

from .backend import MAX_EVENTS, METRIC_UNITS, OpsError, clip_line, rfc3339

REVISION = "deployment.kubernetes.io/revision"
# Kubernetes' name-suffix alphabet (no vowels, no 0/1/3), so CronJob pods `<name>-<digits>-…` rarely match.
HASH = "[bcdfghjklmnpqrstvwxz2456789]"
PROMQL = {
    "cpu_cores": 'sum(rate(container_cpu_usage_seconds_total{%(sel)s,container!=""}[5m]))',
    "memory_bytes": 'sum(container_memory_working_set_bytes{%(sel)s,container!=""})',
    "restarts": "sum(increase(kube_pod_container_status_restarts_total{%(sel)s}[5m]))",
    "error_rate": 'sum(rate(http_requests_total{%(sel)s,code=~"5.."}[5m]))'
    " / sum(rate(http_requests_total{%(sel)s}[5m]))",
    "latency_p99_ms": "1000 * histogram_quantile(0.99,"
    " sum by (le) (rate(http_request_duration_seconds_bucket{%(sel)s}[5m])))",
    "request_rate": "sum(rate(http_requests_total{%(sel)s}[5m]))",
}
_UPSTREAM_CODES = {403: "forbidden", 404: "not_found", 409: "conflict", 422: "rejected"}


def selector(namespace: str, deployment: str) -> str:
    """Label selector for a deployment's pods: <deployment>-<pod-template-hash>-<suffix>."""
    return f'namespace="{namespace}",pod=~"{deployment}-{HASH}{{5,10}}-{HASH}{{5}}"'


def _parse_ts(value: str) -> str:
    return rfc3339(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


def _revision(obj: Mapping[str, Any]) -> int:
    return int(obj["metadata"].get("annotations", {}).get(REVISION, "0"))


def _involves(event: Mapping[str, Any], deployment: str) -> bool:
    """Events about the deployment itself, its ReplicaSets or its pods."""
    obj = event["involvedObject"].get("name", "")
    return obj == deployment or re.fullmatch(f"{deployment}-{HASH}{{5,10}}(-{HASH}{{5}})?", obj) is not None


def _status(dep: Mapping[str, Any]) -> str:
    spec, st = dep["spec"], dep.get("status", {})
    conditions = {c["type"]: c for c in st.get("conditions", [])}
    if conditions.get("Progressing", {}).get("reason") == "ProgressDeadlineExceeded":
        return "Failed"
    want = spec.get("replicas", 1)
    if st.get("updatedReplicas", 0) < want:
        return "Progressing"
    return "Healthy" if st.get("readyReplicas", 0) >= want and st.get("availableReplicas", 0) >= want else "Degraded"


class KubernetesBackend:
    def __init__(self, kube: httpx.AsyncClient, prom: httpx.AsyncClient, loki: httpx.AsyncClient, probe_namespace: str):
        self.kube, self.prom, self.loki, self.probe_namespace = kube, prom, loki, probe_namespace

    @classmethod
    def from_env(cls, env: Mapping[str, str], namespaces: list[str]) -> "KubernetesBackend":
        missing = [k for k in ("KUBE_API_URL", "KUBE_CA_PEM", "KUBE_TOKEN", "PROM_URL", "LOKI_URL") if not env.get(k)]
        if missing:
            raise ValueError(f"missing {', '.join(missing)}")
        if not env["KUBE_API_URL"].startswith("https://"):
            raise ValueError("KUBE_API_URL must be https")
        tls = ssl.create_default_context(cadata=env["KUBE_CA_PEM"])
        kube = httpx.AsyncClient(
            base_url=env["KUBE_API_URL"],
            verify=tls,
            timeout=20,
            headers={"Authorization": f"Bearer {env['KUBE_TOKEN']}"},
        )
        loki_headers = {"Authorization": f"Bearer {env['LOKI_TOKEN']}"} if env.get("LOKI_TOKEN") else {}
        prom = httpx.AsyncClient(base_url=env["PROM_URL"], timeout=20)
        loki = httpx.AsyncClient(base_url=env["LOKI_URL"], timeout=20, headers=loki_headers)
        return cls(kube, prom, loki, namespaces[0])

    async def _json(self, client: httpx.AsyncClient, method: str, url: str, **kw: Any) -> Any:
        try:
            resp = await client.request(method, url, **kw)
        except httpx.HTTPError:
            raise OpsError("backend_unavailable") from None
        if not resp.is_success:  # a 3xx is not a success either: nothing was changed
            raise OpsError(_UPSTREAM_CODES.get(resp.status_code, "backend_unavailable"))
        return resp.json()

    def _apps(self, ns: str, name: str = "") -> str:
        return f"/apis/apps/v1/namespaces/{ns}/deployments" + (f"/{name}" if name else "")

    async def healthy(self) -> bool:
        try:
            await self._json(self.kube, "GET", self._apps(self.probe_namespace), params={"limit": 1})
        except OpsError:
            return False
        return True

    async def get_logs(self, namespace, deployment, since_minutes, max_lines, contains) -> dict[str, Any]:
        query = "{" + selector(namespace, deployment) + "}"
        if contains is not None:
            query += " |= " + json.dumps(contains, ensure_ascii=False)  # a quoted LogQL string literal
        now = time.time()
        params = {"query": query, "start": int((now - 60 * since_minutes) * 1e9), "end": int(now * 1e9)}
        data = await self._json(self.loki, "GET", "/loki/api/v1/query_range", params={**params, "limit": max_lines + 1})
        lines = [
            {"ts": rfc3339(int(ts) / 1e9), "pod": stream["stream"].get("pod", ""), "line": clip_line(line)}
            for stream in data["data"]["result"]
            for ts, line in stream["values"]
        ]
        lines.sort(key=lambda entry: entry["ts"])
        return {"lines": lines[-max_lines:], "truncated": len(lines) > max_lines}

    async def query_metrics(self, namespace, deployment, metric, window_minutes, step_seconds) -> dict[str, Any]:
        now = time.time()
        params = {
            "query": PROMQL[metric] % {"sel": selector(namespace, deployment)},
            "start": now - 60 * window_minutes,
            "end": now,
            "step": step_seconds,
        }
        data = await self._json(self.prom, "GET", "/api/v1/query_range", params=params)
        series = data["data"]["result"]
        values = series[0]["values"] if series else []
        points = [[rfc3339(float(t)), float(v)] for t, v in values if v not in ("NaN", "+Inf", "-Inf")]
        return {"metric": metric, "unit": METRIC_UNITS[metric], "points": points}

    async def list_deployments(self, namespace: str) -> dict[str, Any]:
        items = (await self._json(self.kube, "GET", self._apps(namespace)))["items"]
        return {"deployments": [self._summary(d) for d in items]}

    def _summary(self, dep: Mapping[str, Any]) -> dict[str, Any]:
        st = dep.get("status", {})
        return {
            "name": dep["metadata"]["name"],
            "replicas": dep["spec"].get("replicas", 1),
            "ready": st.get("readyReplicas", 0),
            "available": st.get("availableReplicas", 0),
            "revision": _revision(dep),
            "image": dep["spec"]["template"]["spec"]["containers"][0]["image"],
            "status": _status(dep),
        }

    async def _owned_replicasets(self, namespace: str, dep: Mapping[str, Any]) -> list[dict[str, Any]]:
        path = f"/apis/apps/v1/namespaces/{namespace}/replicasets"
        items = (await self._json(self.kube, "GET", path))["items"]
        uid = dep["metadata"]["uid"]
        return [rs for rs in items if any(o.get("uid") == uid for o in rs["metadata"].get("ownerReferences", []))]

    async def describe_deployment(self, namespace: str, name: str) -> dict[str, Any]:
        dep = await self._json(self.kube, "GET", self._apps(namespace, name))
        replicasets = await self._owned_replicasets(namespace, dep)
        events = (await self._json(self.kube, "GET", f"/api/v1/namespaces/{namespace}/events"))["items"]
        related = [e for e in events if _involves(e, name)]
        related.sort(key=lambda e: e.get("lastTimestamp") or e.get("eventTime") or "")
        return {
            "name": name,
            "revision": _revision(dep),
            "image": dep["spec"]["template"]["spec"]["containers"][0]["image"],
            "conditions": [
                f"{c['type']}={c['status']}: {c.get('reason', '')}" for c in dep.get("status", {}).get("conditions", [])
            ],
            "events": [
                f"{e.get('type', '')} {e.get('reason', '')} {e['involvedObject'].get('kind', '').lower()}/"
                f"{e['involvedObject'].get('name', '')}: {clip_line(e.get('message', ''))}"
                for e in related[-MAX_EVENTS:]
            ],
            "revisions": sorted(
                (
                    {
                        "revision": _revision(rs),
                        "image": rs["spec"]["template"]["spec"]["containers"][0]["image"],
                        "created": _parse_ts(rs["metadata"]["creationTimestamp"]),
                    }
                    for rs in replicasets
                ),
                key=lambda r: r["revision"],
            ),
        }

    async def restart_deployment(self, namespace: str, name: str, reason: str) -> dict[str, Any]:
        restarted_at = rfc3339(time.time())
        patch = {
            "spec": {"template": {"metadata": {"annotations": {"kubectl.kubernetes.io/restartedAt": restarted_at}}}}
        }
        headers = {"Content-Type": "application/strategic-merge-patch+json"}
        dep = await self._json(
            self.kube, "PATCH", self._apps(namespace, name), content=json.dumps(patch), headers=headers
        )
        return {"restarted_at": restarted_at, "observed_generation": dep["metadata"]["generation"]}

    async def rollback_deployment(self, namespace: str, name: str, to_revision: int, reason: str) -> dict[str, Any]:
        dep = await self._json(self.kube, "GET", self._apps(namespace, name))
        current = _revision(dep)
        if dep["spec"].get("paused"):
            raise OpsError("deployment_paused")  # like `kubectl rollout undo`: a paused rollout would not happen
        if to_revision == current:
            raise OpsError("same_revision")
        replicasets = await self._owned_replicasets(namespace, dep)
        target = next((rs for rs in replicasets if _revision(rs) == to_revision), None)
        if target is None:
            raise OpsError("revision_not_found")
        template = copy.deepcopy(target["spec"]["template"])
        template.get("metadata", {}).get("labels", {}).pop("pod-template-hash", None)
        # The `test` op makes the patch fail (409/422) if the deployment changed since we read it.
        patch = [
            {"op": "test", "path": "/metadata/resourceVersion", "value": dep["metadata"]["resourceVersion"]},
            {"op": "replace", "path": "/spec/template", "value": template},
        ]
        headers = {"Content-Type": "application/json-patch+json"}
        await self._json(self.kube, "PATCH", self._apps(namespace, name), content=json.dumps(patch), headers=headers)
        new_revision = max([current, *(_revision(rs) for rs in replicasets)]) + 1
        return {"from_revision": current, "to_revision": to_revision, "new_revision": new_revision}

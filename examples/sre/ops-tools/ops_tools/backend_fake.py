"""In-process fake cluster for the demo and CI (design/14 §3.5). State lives in memory only.

Fake mode refuses every call unless `OPS_FAKE_TOKEN` is set, so CI exercises tool-credential
injection (TLH-003). A deployment's health follows the image of its current revision: restarting
a bad revision keeps it failing; rolling back to a good one makes it Healthy.
"""

import hashlib
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

import yaml

from .backend import MAX_EVENTS, METRIC_UNITS, OpsError, clip_line, rfc3339

LOG_INTERVAL_SECONDS = 30


@dataclass
class _Deployment:
    name: str
    replicas: int
    revisions: dict[int, dict[str, Any]]
    failing_events: list[str]
    history: list[tuple[float, bool]]  # (since, healthy), oldest first
    generation: int = 1
    restarted_at: str | None = None
    current: int = field(init=False)

    def __post_init__(self) -> None:
        self.current = max(self.revisions)

    def healthy_at(self, t: float) -> bool:
        return next((ok for since, ok in reversed(self.history) if since <= t), self.history[0][1])

    def pods(self) -> list[str]:
        digest = hashlib.sha256(f"{self.name}:{self.current}".encode()).hexdigest()
        return [f"{self.name}-{digest[:10]}-{digest[10 + 5 * i : 15 + 5 * i]}" for i in range(self.replicas)]


class FakeBackend:
    def __init__(self, scenario: Mapping[str, Any], token: str | None, clock: Callable[[], float] = time.time):
        self.clock = clock
        self.token = token
        self.metrics = scenario["metrics"]
        self.logs = scenario["logs"]
        now = clock()
        incident = now - 60 * scenario["incident_minutes_ago"]
        self.deployments: dict[tuple[str, str], _Deployment] = {}
        for d in scenario["deployments"]:
            revisions = {
                r["revision"]: {
                    "image": r["image"],
                    "healthy": r["healthy"],
                    "created": now - 60 * r["created_minutes_ago"],
                }
                for r in d["revisions"]
            }
            healthy_now = revisions[max(revisions)]["healthy"]
            history = [(float("-inf"), True)] + ([] if healthy_now else [(incident, False)])
            self.deployments[(d["namespace"], d["name"])] = _Deployment(
                d["name"], d["replicas"], revisions, d.get("failing_events", []), history
            )

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "FakeBackend":
        with open(env.get("OPS_FAKE_SCENARIO", ""), encoding="utf-8") as f:
            return cls(yaml.safe_load(f), env.get("OPS_FAKE_TOKEN") or None)

    def _get(self, namespace: str, name: str) -> _Deployment:
        if not self.token:
            raise OpsError("credential_missing")
        dep = self.deployments.get((namespace, name))
        if dep is None:
            raise OpsError("not_found")
        return dep

    async def healthy(self) -> bool:
        return bool(self.token)

    async def get_logs(self, namespace, deployment, since_minutes, max_lines, contains) -> dict[str, Any]:
        dep = self._get(namespace, deployment)
        now = self.clock()
        lines: list[dict[str, Any]] = []
        t = now - now % LOG_INTERVAL_SECONDS
        while t > now - 60 * since_minutes and len(lines) <= max_lines:
            template = self.logs["healthy" if dep.healthy_at(t) else "failing"]
            for i, pod in enumerate(dep.pods()):
                line = template[int(t // LOG_INTERVAL_SECONDS + i) % len(template)]
                if contains is None or contains in line:
                    lines.append({"ts": rfc3339(t), "pod": pod, "line": clip_line(line)})
            t -= LOG_INTERVAL_SECONDS
        lines.reverse()
        return {"lines": lines[-max_lines:], "truncated": len(lines) > max_lines}

    async def query_metrics(self, namespace, deployment, metric, window_minutes, step_seconds) -> dict[str, Any]:
        dep = self._get(namespace, deployment)
        now = self.clock()
        start = now - 60 * window_minutes
        points = []
        for i in range(60 * window_minutes // step_seconds + 1):
            t = start + i * step_seconds
            points.append([rfc3339(t), self.metrics["healthy" if dep.healthy_at(t) else "failing"][metric]])
        return {"metric": metric, "unit": METRIC_UNITS[metric], "points": points}

    async def list_deployments(self, namespace: str) -> dict[str, Any]:
        if not self.token:
            raise OpsError("credential_missing")
        now = self.clock()
        return {"deployments": [self._summary(d, now) for (ns, _), d in self.deployments.items() if ns == namespace]}

    def _summary(self, dep: _Deployment, now: float) -> dict[str, Any]:
        ok = dep.healthy_at(now)
        ready = dep.replicas if ok else 1
        return {
            "name": dep.name,
            "replicas": dep.replicas,
            "ready": ready,
            "available": ready,
            "revision": dep.current,
            "image": dep.revisions[dep.current]["image"],
            "status": "Healthy" if ok else "Degraded",
        }

    async def describe_deployment(self, namespace: str, name: str) -> dict[str, Any]:
        dep = self._get(namespace, name)
        ok = dep.healthy_at(self.clock())
        if ok:
            conditions = ["Available=True: MinimumReplicasAvailable", "Progressing=True: NewReplicaSetAvailable"]
            events: list[str] = []
        else:
            conditions = ["Available=False: MinimumReplicasUnavailable", "Progressing=True: ReplicaSetUpdated"]
            events = [e.format(pod=pod) for pod in dep.pods() for e in dep.failing_events][:MAX_EVENTS]
        return {
            "name": dep.name,
            "revision": dep.current,
            "image": dep.revisions[dep.current]["image"],
            "conditions": conditions,
            "events": events,
            "revisions": [
                {"revision": rev, "image": r["image"], "created": rfc3339(r["created"])}
                for rev, r in sorted(dep.revisions.items())
            ],
        }

    async def restart_deployment(self, namespace: str, name: str, reason: str) -> dict[str, Any]:
        dep = self._get(namespace, name)
        dep.generation += 1
        dep.restarted_at = rfc3339(self.clock())
        return {"restarted_at": dep.restarted_at, "observed_generation": dep.generation}

    async def rollback_deployment(self, namespace: str, name: str, to_revision: int, reason: str) -> dict[str, Any]:
        dep = self._get(namespace, name)
        if to_revision == dep.current:
            raise OpsError("same_revision")
        if to_revision not in dep.revisions:
            raise OpsError("revision_not_found")
        now = self.clock()
        # Like Kubernetes: the old template becomes a new revision and leaves the history.
        from_revision, new_revision = dep.current, max(dep.revisions) + 1
        dep.revisions[new_revision] = {**dep.revisions.pop(to_revision), "created": now}
        dep.current = new_revision
        dep.generation += 1
        dep.history.append((now, dep.revisions[new_revision]["healthy"]))
        return {"from_revision": from_revision, "to_revision": to_revision, "new_revision": new_revision}

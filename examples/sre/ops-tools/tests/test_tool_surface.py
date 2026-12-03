import json
import os

import yaml

from conftest import ROOT, rpc

SNAPSHOT = ROOT / "tests" / "snapshots" / "tools_list.json"
EXPECTED_RULES = [
    {"apiGroups": ["apps"], "resources": ["deployments", "replicasets"], "verbs": ["get", "list", "watch"]},
    {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["patch"]},
    {"apiGroups": [""], "resources": ["pods", "pods/log", "events"], "verbs": ["get", "list", "watch"]},
]
SIX = {
    "get_logs",
    "query_metrics",
    "list_deployments",
    "describe_deployment",
    "restart_deployment",
    "rollback_deployment",
}


def test_sre_003_tool_surface(client):
    # contract: SRE-003
    tools = rpc(client, "tools/list").json()["result"]["tools"]
    assert {t["name"] for t in tools} == SIX
    assert all(t["inputSchema"]["additionalProperties"] is False for t in tools)
    if os.environ.get("UPDATE_SNAPSHOTS"):
        SNAPSHOT.write_text("[\n" + ",\n".join(json.dumps(t, sort_keys=True) for t in tools) + "\n]\n")
    assert tools == json.loads(SNAPSHOT.read_text())


def test_sre_003_rbac_lint():
    # contract: SRE-003
    docs = list(yaml.safe_load_all((ROOT / "k8s" / "rbac.yaml").read_text()))
    assert {d["kind"] for d in docs} == {"ServiceAccount", "Role", "RoleBinding"}  # nothing cluster-wide
    roles = [d for d in docs if d["kind"] == "Role"]
    assert {r["metadata"]["namespace"] for r in roles} == {"checkout", "payments", "staging"}
    for role in roles:  # exact allowlist: anything added to a Role fails the lint
        assert role["metadata"]["name"] == "fort-ops"
        assert role["rules"] == EXPECTED_RULES
        for rule in role["rules"]:
            assert not {"delete", "create", "update", "deletecollection", "*"} & set(rule["verbs"])
            assert not {"deployments/scale", "*"} & set(rule["resources"])
    bindings = [d for d in docs if d["kind"] == "RoleBinding"]
    assert sorted(b["metadata"]["namespace"] for b in bindings) == sorted(r["metadata"]["namespace"] for r in roles)
    for binding in bindings:
        assert binding["roleRef"] == {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "fort-ops"}
        assert binding["subjects"] == [{"kind": "ServiceAccount", "name": "fort-ops", "namespace": "fort-ops"}]

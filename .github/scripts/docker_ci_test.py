"""Hermetic tests for docker_ci_guard (SPA-336): hosted-context checks, preflight, own-ID cleanup.

Nothing here connects to Docker, starts a VM or runs Cargo: a fake Engine answers every request and
records it, so a test can also assert which calls were never made.
Run: python3 -m unittest discover -s .github/scripts -p 'docker_ci*_test.py'
"""

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import docker_ci_guard as g  # noqa: E402

HOSTED = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_OS": "Linux",
          "RUNNER_ARCH": "X64"}
IMAGE_ID = "sha256:" + "a" * 64
BASE_TIME = "2027-01-15T08:00:00.000000000Z"
BASE_UNIX = int(datetime.fromisoformat("2027-01-15T08:00:00+00:00").timestamp())
CREATED = BASE_UNIX + 100
DAEMON = "DAEMON:ID:1"


def labels(rev="1", sid="ts1"):
    return {g.L_MANAGED: "fortd", g.L_PROJECT: "p1", g.L_SERVER: sid, g.L_REV: rev}


def good_network(nid="net-new"):
    return {"Id": nid, "Name": "fort-tools", "Driver": "bridge", "EnableIPv6": False,
            "IPAM": {"Config": [{"Subnet": "172.30.0.0/24"}]}, "Containers": {},
            "Options": {"com.docker.network.bridge.name": "arc-tools0",
                        "com.docker.network.bridge.enable_icc": "false",
                        "com.docker.network.bridge.enable_ip_masquerade": "true"},
            "Labels": {g.L_MANAGED: "fortd"}, "Created": BASE_TIME}


class FakeDocker:
    """A tiny Engine. `calls` lists (method, path-with-query); `mutations` those that change state."""

    def __init__(self):
        self.version = {"Version": "28.0.4", "ApiVersion": "1.48", "MinAPIVersion": "1.24",
                       "Os": "linux", "Arch": "amd64"}
        self.info = {"ID": DAEMON, "SystemTime": BASE_TIME}
        self.containers = {}  # id -> dict(Names, Labels, ImageID, Created, State)
        self.networks = {}
        self.calls = []
        self.down = False
        self.delete_status = {}  # id -> forced status
        self.on_delete = None

    def add_container(self, cid, name, lab, image=IMAGE_ID, created=CREATED, state="running"):
        self.containers[cid] = {"Id": cid, "Names": ["/" + name], "Labels": lab, "ImageID": image,
                                "Created": created, "State": state}

    def transport(self, method, path, body=None):
        self.calls.append((method, path))
        if self.down:
            raise OSError("docker.sock: connection refused")
        u = urlparse(path)
        p = u.path.removeprefix(g.API)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if method == "GET" and p == "/version":
            return 200, self.version
        if method == "GET" and p == "/info":
            return 200, self.info
        if method == "GET" and p == "/containers/json":
            items = list(self.containers.values())
            want = json.loads(q["filters"]).get("name", []) if "filters" in q else []
            if want:
                items = [c for c in items if any(w in n for n in c["Names"] for w in want)]
            if q.get("all") != "true":
                items = [c for c in items if c["State"] == "running"]
            return 200, items
        if method == "GET" and p.startswith("/containers/") and p.endswith("/json"):
            c = self.containers.get(p.split("/")[2])
            return (200, c) if c else (404, None)
        if method == "DELETE" and p.startswith("/containers/"):
            cid = p.split("/")[2]
            if self.on_delete:
                self.on_delete(cid)
            if cid in self.delete_status:
                if self.delete_status[cid] == 404:
                    self.containers.pop(cid, None)  # someone else removed it first
                return self.delete_status[cid], None
            if cid in self.containers:
                del self.containers[cid]
                return 204, None
            return 404, None
        if method == "GET" and p == "/networks":
            return 200, list(self.networks.values())
        if method == "GET" and p.startswith("/networks/"):
            n = self.networks.get(p.split("/")[2])
            return (200, n) if n else (404, None)
        if method == "DELETE" and p.startswith("/networks/"):
            nid = p.split("/")[2]
            if nid in self.networks:
                del self.networks[nid]
                return 204, None
            return 404, None
        if method == "GET" and p.startswith("/images/"):
            return 200, {"Id": IMAGE_ID, "RepoDigests": [g.BUSYBOX.removeprefix("docker.io/library/")]}
        return 500, {"message": "unexpected " + method + " " + path}

    def mutations(self):
        return [c for c in self.calls if c[0] != "GET"]


def shell_ok(overrides=None):
    answers = {"ps": "bash\nsleep\n", "ip-link": "1: lo: <LOOPBACK>\n2: eth0: <UP>\n",
               "ip-route": "default via 10.1.0.1 dev eth0\n10.1.0.0/16 dev eth0\n"}
    answers.update(overrides or {})

    def run(kind):
        return answers[kind]
    return run


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="docker-ci-test-")
        self.state = os.path.join(self.tmp, "state.json")
        self.d = FakeDocker()
        self.clock = [0.0]

    def engine(self, budget=60.0):
        return g.Engine(self.d.transport, deadline=g.Deadline(budget, now=lambda: self.clock[0]))

    def preflight(self, shell=None, run_id="run-1"):
        return g.preflight(self.engine(), self.state, run_id, shell or shell_ok())

    def armed_state(self):
        self.preflight()
        g.set_fixture_image(self.state, IMAGE_ID)
        return g.load_state(self.state)


class HostedTests(Case):
    def test_refuses_a_non_hosted_or_non_linux_runner_before_any_docker_request(self):
        for env, plat, machine in [({}, "linux", "x86_64"),
                                   (dict(HOSTED, RUNNER_ENVIRONMENT="self-hosted"), "linux", "x86_64"),
                                   (dict(HOSTED, RUNNER_OS="macOS"), "linux", "x86_64"),
                                   (dict(HOSTED, RUNNER_ARCH="ARM64"), "linux", "x86_64"),
                                   (HOSTED, "darwin", "arm64"), (HOSTED, "linux", "aarch64")]:
            with self.assertRaises(g.Refuse):
                g.require_hosted(env, plat, machine)
        g.require_hosted(HOSTED, "linux", "x86_64")
        self.assertEqual(self.d.calls, [])


class PreflightTests(Case):
    def test_clean_host_arms_the_state_with_the_baseline(self):
        self.d.add_container("foreign1", "somebody-else", {"x": "y"})
        s = self.preflight()
        self.assertTrue(s["armed"])
        self.assertEqual(s["daemon_id"], DAEMON)
        self.assertEqual(s["baseline_containers"], ["foreign1"])
        self.assertTrue(s["sessions_safe"])
        self.assertEqual(self.d.mutations(), [])
        self.assertEqual(g.load_state(self.state)["run_id"], "run-1")

    def test_exact_engine_name_filter_is_asked_with_all_containers(self):
        self.preflight()
        wanted = [c for c in self.d.calls if "containers/json" in c[1] and "filters" in c[1]]
        self.assertEqual(len(wanted), 1, self.d.calls)
        q = parse_qs(urlparse(wanted[0][1]).query)
        self.assertEqual(q["all"], ["true"])
        self.assertEqual(json.loads(q["filters"][0]), {"name": ["arc-tool-acme-ops-"]})

    def refused(self, why, shell=None):
        with self.assertRaises(g.Refuse) as cm:
            self.preflight(shell=shell)
        self.assertIn(why, str(cm.exception))
        self.assertEqual(self.d.mutations(), [])
        self.assertFalse(os.path.exists(self.state), "a refused preflight leaves nothing armed")

    def test_daemon_down_or_invalid_api_refuses(self):
        self.d.down = True
        self.refused("docker")

    def test_api_bounds_must_contain_1_48(self):
        for lo, hi in [("1.49", "1.50"), ("1.24", "1.47"), ("x", "1.48"), ("1.24", "")]:
            self.d.version.update(MinAPIVersion=lo, ApiVersion=hi)
            with self.assertRaises(g.Refuse):
                self.preflight()
        self.d.version.update(MinAPIVersion="1.24", ApiVersion="1.48", Version="27.5.1")
        self.refused("28")
        self.d.version.update(Version="28.0.4", Arch="arm64")
        self.refused("amd64")

    def test_running_fortd_refuses(self):
        self.refused("fortd", shell_ok({"ps": "bash\nfortd\n"}))

    def test_a_managed_container_even_stopped_refuses(self):
        self.d.add_container("m1", "unrelated", {g.L_MANAGED: "fortd"}, state="exited")
        self.refused("managed")

    def test_unlabelled_stopped_container_matching_the_cleanup_name_filter_refuses(self):
        self.d.add_container("u1", "arc-tool-acme-ops-7-xyz", {}, state="exited")
        self.refused("arc-tool-acme-ops-")

    def test_foreign_name_containing_the_matching_substring_refuses(self):
        self.d.add_container("f1", "someone-arc-tool-acme-ops-thing", {"a": "b"}, state="exited")
        self.refused("arc-tool-acme-ops-")

    def test_existing_network_or_bridge_or_overlap_refuses(self):
        self.d.networks["n1"] = dict(good_network("n1"))
        self.refused("fort-tools")
        self.d.networks.clear()
        other = good_network("n2")
        other["Name"] = "other"
        other["Options"] = {"com.docker.network.bridge.name": "arc-tools0"}
        self.d.networks["n2"] = other
        self.refused("arc-tools0")
        other["Options"] = {}
        other["IPAM"] = {"Config": [{"Subnet": "172.30.0.0/16"}]}
        self.refused("overlap")

    def test_host_bridge_or_specific_route_overlap_refuses_but_the_default_route_is_ignored(self):
        self.refused("arc-tools0", shell_ok({"ip-link": "5: arc-tools0: <UP>\n"}))
        self.refused("overlap", shell_ok({"ip-route": "default via 172.30.0.1 dev eth0\n172.30.0.0/24 dev x\n"}))
        self.preflight(shell=shell_ok({"ip-route": "default via 172.30.0.1 dev eth0\n"}))

    def test_uncertain_inventory_refuses(self):
        def bad(kind):
            raise OSError("ps failed")
        self.refused("inventory", bad)


class CleanupTests(Case):
    def new_container(self, cid, rev="1", sid="ts1", **kw):
        self.d.add_container(cid, f"arc-tool-acme-ops-{rev}-{sid}", labels(rev, sid), **kw)

    def run_cleanup(self, budget=60.0):
        return g.cleanup(self.engine(budget), self.state)

    def test_unarmed_state_does_no_docker_mutation(self):
        with self.assertRaises(g.Refuse):
            self.preflight(shell=shell_ok({"ps": "fortd\n"}))
        r = self.run_cleanup()
        self.assertTrue(r.ok)
        self.assertEqual(self.d.mutations(), [])

    def test_deletes_only_eligible_ids_and_the_new_network(self):
        self.d.add_container("foreign1", "foreign", {"x": "y"})
        self.d.networks["foreign-net"] = {"Id": "foreign-net", "Name": "bridge", "Driver": "bridge"}
        self.armed_state()
        self.new_container("mine1", "1", "tsa")
        self.new_container("mine2", "2", "tsb", state="exited")
        self.d.networks["net-new"] = good_network()
        r = self.run_cleanup()
        self.assertTrue(r.ok, r)
        self.assertEqual(sorted(self.d.containers), ["foreign1"])
        self.assertEqual(sorted(self.d.networks), ["foreign-net"])
        deleted = [p for m, p in self.d.mutations()]
        self.assertTrue(all("foreign" not in p for p in deleted), deleted)

    def test_a_baseline_id_is_never_eligible_even_if_it_looks_ours(self):
        state = self.armed_state()
        c = {"Id": "old1", "Names": ["/arc-tool-acme-ops-1-ts1"], "Labels": labels(), "ImageID": IMAGE_ID,
             "Created": CREATED}
        self.assertTrue(g.is_ours(c, state))
        state["baseline_containers"] = ["old1"]
        self.assertFalse(g.is_ours(c, state))

    def test_mismatched_label_image_name_or_time_is_unknown_and_untouched(self):
        self.armed_state()
        self.new_container("badimage", image="sha256:" + "b" * 64)
        self.new_container("badtime", created=BASE_UNIX - 10_000)
        self.d.add_container("badname", "arc-tool-acme-ops-9-zzz", labels("1", "ts9"))
        lab = labels()
        lab[g.L_MANAGED] = "someone"
        self.d.add_container("badlabel", "arc-tool-acme-ops-1-ts1", lab)
        r = self.run_cleanup()
        self.assertFalse(r.ok)
        self.assertEqual(self.d.mutations(), [])
        self.assertEqual(sorted(self.d.containers), ["badimage", "badlabel", "badname", "badtime"])
        self.assertIn("unknown", r.notes[0] if r.notes else "unknown")

    def test_a_changed_daemon_identity_refuses_every_deletion(self):
        self.armed_state()
        self.new_container("mine1")
        self.d.info["ID"] = "OTHER"
        r = self.run_cleanup()
        self.assertFalse(r.ok)
        self.assertEqual(self.d.mutations(), [])

    def test_unsafe_sessions_forbid_docker_deletion(self):
        self.armed_state()
        self.new_container("mine1")
        g.mark_sessions(self.state, safe=False)
        r = self.run_cleanup()
        self.assertFalse(r.ok)
        self.assertEqual(self.d.mutations(), [])

    def test_404_is_success_and_metadata_changed_between_persist_and_delete_is_not_deleted(self):
        self.armed_state()
        self.new_container("mine1")
        self.new_container("mine2", "2", "tsb")
        self.d.delete_status["mine1"] = 404  # already gone: success
        seen = {}

        def change(cid):
            seen[cid] = True
        self.d.on_delete = change
        r = self.run_cleanup()
        self.assertTrue(r.ok, r)

        self.new_container("late", "3", "tsc")
        saved = g.load_state(self.state)
        saved["eligible"] = ["late"]
        g.save_state(self.state, saved)
        self.d.containers["late"]["Labels"][g.L_MANAGED] = "other"  # changed after being persisted
        before = len(self.d.mutations())
        r = self.run_cleanup()
        self.assertFalse(r.ok)
        self.assertEqual(len(self.d.mutations()), before)
        self.assertIn("late", self.d.containers)

    def test_partial_failure_fails_the_run_and_keeps_going_with_the_rest(self):
        self.armed_state()
        self.new_container("mine1")
        self.new_container("mine2", "2", "tsb")
        self.d.delete_status["mine1"] = 500
        r = self.run_cleanup()
        self.assertFalse(r.ok)
        self.assertNotIn("mine2", self.d.containers)
        self.assertIn("mine1", self.d.containers)

    def test_exhausted_budget_stops_before_mutating(self):
        self.armed_state()
        self.new_container("mine1")
        self.clock[0] = 0.0
        with self.assertRaises(g.Refuse):
            g.cleanup(g.Engine(self.d.transport, deadline=g.Deadline(0.0, now=lambda: 1.0)), self.state)
        self.assertEqual(self.d.mutations(), [])
        r = g.cleanup_safely(g.Engine(self.d.transport, deadline=g.Deadline(0.0, now=lambda: 1.0)), self.state)
        self.assertFalse(r.ok)

    def test_network_with_endpoints_or_wrong_shape_is_not_removed(self):
        self.armed_state()
        net = good_network()
        net["Containers"] = {"someone": {}}
        self.d.networks["net-new"] = net
        r = self.run_cleanup()
        self.assertFalse(r.ok)
        self.assertIn("net-new", self.d.networks)
        net["Containers"] = {}
        net["Options"]["com.docker.network.bridge.enable_icc"] = "true"
        r = self.run_cleanup()
        self.assertFalse(r.ok)
        self.assertIn("net-new", self.d.networks)

    def test_postcheck_failure_fails_the_run(self):
        self.armed_state()
        self.new_container("mine1")
        original = self.d.transport
        stuck = {"n": 0}

        def sticky(method, path, body=None):
            if method == "DELETE" and "mine1" in path:
                stuck["n"] += 1
                self.d.calls.append((method, path))
                return 204, None  # claims success but the container stays
            return original(method, path, body)
        r = g.cleanup(g.Engine(sticky, deadline=g.Deadline(60, now=lambda: 0.0)), self.state)
        self.assertFalse(r.ok)

    def test_a_network_that_predates_the_run_is_not_removed(self):
        self.armed_state()
        net = good_network()
        net["Created"] = "2027-01-14T08:00:00.000000000Z"
        self.d.networks["net-new"] = net
        r = self.run_cleanup()
        self.assertFalse(r.ok)
        self.assertIn("net-new", self.d.networks)

    def test_a_name_list_with_extra_names_is_not_ours(self):
        state = self.armed_state()
        c = {"Id": "x1", "Names": ["/arc-tool-acme-ops-1-ts1", "/alias"], "Labels": labels(), "ImageID": IMAGE_ID,
             "Created": CREATED}
        self.assertFalse(g.is_ours(c, state))

    def test_a_daemon_swapped_between_deletions_stops_cleanup(self):
        self.armed_state()
        self.new_container("mine1", "1", "tsa")
        self.new_container("mine2", "2", "tsb")
        calls = {"n": 0}
        real = self.d.transport

        def swap(method, path, body=None):
            if method == "DELETE" and "/containers/" in path:
                calls["n"] += 1
                self.d.info["ID"] = "ANOTHER-DAEMON"  # a different daemon answers from now on
            return real(method, path, body)
        r = g.cleanup(g.Engine(swap, deadline=g.Deadline(60, now=lambda: 0.0)), self.state)
        self.assertFalse(r.ok)
        self.assertEqual(calls["n"], 1, "the second deletion must not be sent to a different daemon")

    def test_ids_that_are_not_plain_are_never_put_in_a_url(self):
        self.assertTrue(g.safe_id("a" * 64))
        for bad in ("../x", "a/b", "a?b", "", None, "a" * 200, "x y"):
            self.assertFalse(g.safe_id(bad), bad)
        state = self.armed_state()
        state["eligible"] = ["../../etc"]
        g.save_state(self.state, state)
        r = self.run_cleanup()
        self.assertFalse(r.ok)
        self.assertEqual([c for c in self.d.calls if ".." in c[1]], [])

    def test_stale_state_from_another_run_is_refused(self):
        self.armed_state()
        with self.assertRaises(g.Refuse):
            g.load_state(self.state, run_id="a-different-run")


class FixtureImageTests(Case):
    def test_the_pulled_image_must_match_the_pinned_digest(self):
        self.preflight()
        g.set_fixture_image(self.state, IMAGE_ID)
        self.assertEqual(g.load_state(self.state)["fixture_image_id"], IMAGE_ID)
        bad = FakeDocker()
        bad.transport = lambda m, p, b=None: (200, {"Id": IMAGE_ID, "RepoDigests": ["busybox@sha256:" + "f" * 64]})
        with self.assertRaises(g.Refuse):
            g.verify_image(g.Engine(bad.transport, deadline=g.Deadline(60, now=lambda: 0.0)))


if __name__ == "__main__":
    unittest.main()

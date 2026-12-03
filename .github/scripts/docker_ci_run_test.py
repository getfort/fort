"""Hermetic tests for docker_ci: selection, config, result validation and the whole job flow (SPA-336).

The job is driven with a fake Engine and fake command sessions: nothing connects to Docker or runs Cargo.
Contracts exercised through the real scenario's identity: TLH-002 and TLH-011 (the hardening and
network inspection inside docker_it_scenarios) count only when that exact case is listed, executed and
passed in a fresh report.
Run: python3 -m unittest discover -s .github/scripts -p 'docker_ci*_test.py'
"""

import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import docker_ci as ci  # noqa: E402
import docker_ci_guard as g  # noqa: E402
import docker_ci_process as proc  # noqa: E402
from docker_ci_test import (BASE_UNIX, CREATED, HOSTED, IMAGE_ID, FakeDocker, good_network,  # noqa: E402
                            labels, shell_ok)

REPO_CONFIG = ('[profile.default]\nslow-timeout = { period = "60s", terminate-after = 5 }\n\n'
               '[profile.e2e]\nslow-timeout = { period = "120s", terminate-after = 15 }\n')


def listing(**over):
    suite = {"package-name": "fort-toolhost", "kind": "test", "binary-name": "docker_it",
             "testcases": {"docker_it_scenarios": {"ignored": False, "filter-match": {"status": "matches"}}}}
    suite.update(over)
    return json.dumps({"rust-suites": {"fort-toolhost::docker_it": suite}})


def junit(body='<testcase name="docker_it_scenarios" classname="fort-toolhost::docker_it" time="9"/>'):
    return f'<?xml version="1.0"?><testsuites><testsuite name="fort-toolhost::docker_it">{body}</testsuite></testsuites>'


class SelectionTests(unittest.TestCase):
    def test_the_real_identity_is_required(self):
        ci.validate_selection(listing())  # TLH-002 TLH-011: the one scenario test that inspects them
        bad = [listing(**{"package-name": "other"}), listing(kind="lib"), listing(**{"binary-name": "x"}),
               listing(testcases={"docker_it_scenarios": {"ignored": True}}),
               listing(testcases={"fake_only": {"ignored": False}}),
               listing(testcases={"docker_it_scenarios": {"ignored": False, "filter-match": {"status": "mismatch"}}}),
               json.dumps({"rust-suites": {"fort-toolhost::lifecycle": {}}}), "not json", "{}"]
        for text in bad:
            with self.assertRaises(g.Refuse, msg=text):
                ci.validate_selection(text)

    def test_exact_command_lines(self):
        self.assertEqual(ci.LIST_ARGS[:4], ["cargo", "nextest", "list", "--locked"])
        for flag in ("-p", "fort-toolhost", "--features", "docker-it"):
            self.assertIn(flag, ci.LIST_ARGS)
        run = ci.run_args("/x/nextest.toml")
        for flag in ("--locked", "docker-it", "--test-threads", "--no-tests=fail", "--no-fail-fast",
                     "--retries", "0", "--config-file", "/x/nextest.toml", "--profile", "default"):
            self.assertIn(flag, run)
        self.assertEqual(run[run.index("--test-threads") + 1], "1")
        self.assertNotIn("-E", run, "the whole package runs; nothing is filtered away")


class ConfigTests(unittest.TestCase):
    def test_limits_are_preserved_and_the_junit_section_added(self):
        text = ci.make_run_config(REPO_CONFIG, "docker-ci-1.xml")
        self.assertEqual(ci.timeouts(text), ci.timeouts(REPO_CONFIG))
        self.assertIn('[profile.default.junit]\npath = "docker-ci-1.xml"', text)
        self.assertTrue(text.startswith(REPO_CONFIG.rstrip("\n")))

    def test_an_existing_junit_section_is_refused(self):
        with self.assertRaises(g.Refuse):
            ci.make_run_config(REPO_CONFIG + "[profile.default.junit]\npath = 'x'\n", "u.xml")

    def test_child_env_drops_docker_overrides_and_never_adds_anything_else(self):
        base = {"DOCKER_HOST": "tcp://x", "DOCKER_CONTEXT": "c", "DOCKER_API_VERSION": "1.1",
                "DOCKER_CONFIG": "/home/.docker", "PATH": "/bin", "HOME": "/h"}
        env = ci.child_env(base, "/run/private")
        self.assertEqual(env, {"PATH": "/bin", "HOME": "/h", "DOCKER_CONFIG": "/run/private"})


class ResultTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="docker-ci-res-")
        self.path = os.path.join(self.dir, "report.xml")
        self.started = time.time() - 1

    def write(self, body):
        with open(self.path, "w") as f:
            f.write(body)

    def test_a_fresh_clean_pass_is_accepted(self):
        self.write(junit())
        ci.validate_result(0, self.path, self.started)

    def test_everything_else_is_refused(self):
        cases = {
            "nonzero exit": (101, junit()),
            "skipped": (0, junit('<testcase name="docker_it_scenarios" classname="fort-toolhost::docker_it"><skipped/></testcase>')),
            "failure": (0, junit('<testcase name="docker_it_scenarios" classname="fort-toolhost::docker_it"><failure/></testcase>')),
            "error": (0, junit('<testcase name="docker_it_scenarios" classname="fort-toolhost::docker_it"><error/></testcase>')),
            "flaky": (0, junit('<testcase name="docker_it_scenarios" classname="fort-toolhost::docker_it"><flakyFailure/></testcase>')),
            "wrong case": (0, junit('<testcase name="other" classname="fort-toolhost::docker_it"/>')),
            "wrong binary": (0, junit('<testcase name="docker_it_scenarios" classname="fort-toolhost::lifecycle"/>')),
            "twice": (0, junit('<testcase name="docker_it_scenarios" classname="fort-toolhost::docker_it"/>' * 2)),
            "malformed": (0, "<testsuite"),
        }
        for why, (rc, body) in cases.items():
            self.write(body)
            with self.assertRaises(g.Refuse, msg=why):
                ci.validate_result(rc, self.path, self.started)

    def test_missing_and_stale_reports_are_refused(self):
        with self.assertRaises(g.Refuse):
            ci.validate_result(0, os.path.join(self.dir, "none.xml"), self.started)
        self.write(junit())
        os.utime(self.path, (self.started - 3600, self.started - 3600))
        with self.assertRaises(g.Refuse):
            ci.validate_result(0, self.path, self.started)


class Session:
    """Fake command sessions. `script` maps a command's second word to a callable(argv) -> result."""

    def __init__(self, docker, repo):
        self.docker, self.repo, self.calls, self.fail = docker, repo, [], {}

    def __call__(self, argv, env, cwd, out, err, limit, cancel, on_drained):
        self.calls.append(argv[:3])
        key = argv[1] if argv[0] == "cargo" and argv[1] == "nextest" and len(argv) < 3 else argv[:3]
        kind = "pull" if argv[:2] == ["docker", "pull"] else ("list" if "list" in argv else "run")
        if kind in self.fail:
            outcome = self.fail[kind]
            if isinstance(outcome, Exception):
                on_drained(True)  # the session layer reports its verdict even when it raises
                raise outcome
            on_drained(outcome.safe)
            return outcome
        ok = proc.SessionResult(0)
        if kind == "list":
            with open(out, "w") as f:
                f.write(listing())
        if kind == "run":
            cfg = argv[argv.index("--config-file") + 1]
            with open(cfg) as cf:
                name = [ln for ln in cf.read().splitlines() if ln.startswith("path = ")][0].split('"')[1]
            report_dir = os.path.join(self.repo, "target", "nextest", "default")
            os.makedirs(report_dir, exist_ok=True)
            with open(os.path.join(report_dir, name), "w") as f:
                f.write(junit())
            self.docker.add_container("mine1", "arc-tool-acme-ops-1-ts1", labels("1", "ts1"))
            self.docker.add_container("mine2", "arc-tool-acme-ops-2-ts1", labels("2", "ts1"), state="exited")
            self.docker.networks["net-new"] = good_network()
        on_drained(True)
        return ok


class JobTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="docker-ci-job-")
        self.repo = os.path.join(self.root, "repo")
        os.makedirs(os.path.join(self.repo, ".config"))
        with open(os.path.join(self.repo, ".config", "nextest.toml"), "w") as f:
            f.write(REPO_CONFIG)
        self.d = FakeDocker()
        self.d.add_container("foreign1", "somebody", {"x": "y"})
        self.session = Session(self.d, self.repo)
        self.shell_out = shell_ok()
        self.env = dict(HOSTED, GITHUB_RUN_ID="42", GITHUB_RUN_ATTEMPT="1", GITHUB_SHA="a" * 40,
                        RUNNER_TEMP=os.path.join(self.root, "tmp"))

    def job(self, cancel=None, short=None):
        def short_cmd(argv, limit):
            return {"ps": "bash\n", "ip": "1: lo: <UP>\n"}.get(argv[0], "") if short is None else short(argv, limit)

        def short_real(argv, limit):
            if argv[0] == "ip" and "route" in argv:
                return "default via 10.1.0.1 dev eth0\n"
            return short_cmd(argv, limit)
        return ci.Job(self.env, self.repo, self.session, short_real,
                      lambda budget: g.Engine(self.d.transport, deadline=g.Deadline(budget)),
                      cancel=cancel, platform_info=("linux", "x86_64"), proc_check=lambda: None)

    def summary(self):
        with open(os.path.join(self.repo, "docker-ci-evidence", "summary.json")) as f:
            return json.load(f)

    def test_a_good_run_passes_and_removes_only_its_own_resources(self):
        # TLH-002, TLH-011: the real scenario ran and passed; the host is left as it was found
        self.assertEqual(self.job().run(), 0)
        self.assertEqual(sorted(self.d.containers), ["foreign1"])
        self.assertEqual(self.d.networks, {})
        self.assertTrue(self.summary()["ok"])
        self.assertTrue(os.path.exists(os.path.join(self.repo, "docker-ci-evidence", "junit.xml")))
        self.assertEqual([c[1] for c in self.session.calls], ["pull", "nextest", "nextest"])

    def test_preflight_refusal_runs_nothing_and_changes_nothing(self):
        self.d.add_container("dirty", "unrelated", {g.L_MANAGED: "fortd"})
        self.assertEqual(self.job().run(), 1)
        self.assertEqual(self.session.calls, [])
        self.assertEqual(self.d.mutations(), [])
        self.assertFalse(self.summary()["ok"])

    def test_a_failing_test_fails_the_job_but_cleanup_still_ran(self):
        self.session.fail["run"] = proc.SessionResult(101)
        self.assertEqual(self.job().run(), 1)
        # the failing run never created the containers in this fake, so none are left and none were guessed at
        self.assertEqual(sorted(self.d.containers), ["foreign1"])

    def test_a_setup_panic_after_arming_still_reaches_cleanup(self):
        self.session.fail["pull"] = RuntimeError("boom")
        self.assertEqual(self.job().run(), 1)
        self.assertTrue(any("cleanup ok" in n for n in self.summary()["notes"]))

    def test_a_timeout_fails_the_job(self):
        self.session.fail["run"] = proc.SessionResult(None, timed_out=True)
        self.assertEqual(self.job().run(), 1)
        self.assertTrue(any("exceeded" in n for n in self.summary()["notes"]))

    def test_a_cleanup_failure_cannot_turn_a_green_run_green(self):
        self.d.delete_status["mine1"] = 500
        self.assertEqual(self.job().run(), 1)
        self.assertTrue(any("cleanup FAILED" in n for n in self.summary()["notes"]))

    def test_unsafe_sessions_forbid_docker_deletion(self):
        self.session.fail["run"] = proc.SessionResult(None, safe=False, reason="inventory failed")
        self.d.add_container("mine1", "arc-tool-acme-ops-1-ts1", labels("1", "ts1"))
        self.assertEqual(self.job().run(), 1)
        self.assertIn("mine1", self.d.containers, "nothing is deleted while sessions are unverified")
        self.assertEqual([m for m in self.d.mutations()], [])

    def test_cancellation_fails_the_run_and_cleans_up(self):
        cancel = proc.Cancellation()
        cancel.requested = True
        self.assertEqual(self.job(cancel=cancel).run(), 1)
        self.assertEqual(self.session.calls, [])
        self.assertTrue(any("cleanup ok" in n for n in self.summary()["notes"]))

    def test_a_signal_during_the_final_cleanup_cannot_leave_a_green_run(self):
        cancel = proc.Cancellation()
        job = self.job(cancel=cancel)
        real = job.engine_factory

        def factory(budget):
            if budget == ci.CLEANUP_LIMIT:
                cancel.requested = True  # the signal lands as the cleanup starts
            return real(budget)
        job.engine_factory = factory
        self.assertEqual(job.run(), 1)
        self.assertFalse(self.summary()["ok"])
        self.assertTrue(any("cancelled during the final cleanup" in n for n in self.summary()["notes"]))

    def test_the_cleanup_only_entry_point_also_fails_when_cancelled(self):
        self.assertEqual(self.job().run(), 0)  # a finished run: cleanup is idempotent
        cancel = proc.Cancellation()
        again = self.job(cancel=cancel)
        self.assertEqual(again.cleanup_only(), 0)
        cancel.requested = True
        self.assertEqual(again.cleanup_only(), 1)

    def test_old_evidence_or_state_is_never_reused(self):
        self.assertEqual(self.job().run(), 0)
        again = self.job()
        self.assertEqual(again.run(), 1)  # early failure: same run id, directories already there
        self.assertTrue(self.summary()["ok"], "the earlier summary is untouched, not rewritten as new")

    def test_a_non_hosted_environment_is_refused_before_any_docker_request(self):
        self.env["RUNNER_ENVIRONMENT"] = "self-hosted"
        self.assertEqual(self.job().run(), 1)
        self.assertEqual(self.d.calls, [])
        self.assertEqual(self.session.calls, [])


if __name__ == "__main__":
    unittest.main()

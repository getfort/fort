"""Runs the tool-server Docker scenarios on a disposable GitHub-hosted runner (SPA-336).

    docker_ci.py run                  # guard, pull, list, run, validate, always clean up own IDs
    docker_ci.py --cleanup-state      # idempotent cleanup of the current run's state (workflow always())

It proves the REAL test ran: exactly one listed non-ignored fort-toolhost / docker_it /
docker_it_scenarios, and a fresh JUnit report with that case passed once. It never prunes, never logs
the environment or a Docker response body, and removes only IDs this run created and verified
(docker_ci_guard). Standard library only.
"""

import os
import platform
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import docker_ci_guard as guard  # noqa: E402
import docker_ci_process as proc  # noqa: E402

PKG, BINARY, CASE = "fort-toolhost", "docker_it", "docker_it_scenarios"
BINARY_ID = f"{PKG}::{BINARY}"
PULL_LIMIT, TOTAL_LIMIT, CLEANUP_LIMIT, SHORT_LIMIT = 180, 35 * 60, 60, 20  # TOTAL: pull+build+list+run
DROP_ENV = ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_API_VERSION", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY",
            "DOCKER_CONFIG", "DOCKER_DEFAULT_PLATFORM")
LIST_ARGS = ["cargo", "nextest", "list", "--locked", "-p", PKG, "--features", "docker-it",
             "--message-format", "json"]


def run_args(config):
    """The real run: the whole package with docker-it, serial, no retries, fail on no tests."""
    return ["cargo", "nextest", "run", "--locked", "-p", PKG, "--features", "docker-it", "--profile",
            "default", "--test-threads", "1", "--no-tests=fail", "--no-fail-fast", "--retries", "0",
            "--config-file", config]


def validate_selection(list_json):
    """Exactly one listed, non-ignored `docker_it_scenarios` of package fort-toolhost, kind test,
    binary docker_it. Other passing tests can never stand in for it."""
    import json
    try:
        suite = json.loads(list_json)["rust-suites"][BINARY_ID]
    except (ValueError, KeyError, TypeError) as e:
        raise guard.Refuse(f"the real test binary {BINARY_ID} is not listed ({type(e).__name__})") from e
    if (suite.get("package-name"), suite.get("kind"), suite.get("binary-name")) != (PKG, "test", BINARY):
        raise guard.Refuse("the listed binary is not fort-toolhost / test / docker_it")
    case = (suite.get("testcases") or {}).get(CASE)
    if not isinstance(case, dict) or case.get("ignored") is not False:
        raise guard.Refuse(f"{CASE} is missing from the list or ignored")
    if (case.get("filter-match") or {}).get("status") not in (None, "matches"):
        raise guard.Refuse(f"{CASE} is excluded by a filter")


def timeouts(text):
    """The slow-timeout lines of a nextest config, for comparing before and after our edit."""
    return [ln.strip() for ln in text.splitlines() if ln.strip().startswith("slow-timeout")]


def make_run_config(repo_config, junit_name):
    """The repository config, unchanged, plus a default-profile JUnit section with a unique name."""
    if "[profile.default.junit]" in repo_config:
        raise guard.Refuse("the repository config already has a JUnit section; refusing to guess")
    text = repo_config.rstrip("\n") + f'\n\n[profile.default.junit]\npath = "{junit_name}"\n'
    if timeouts(text) != timeouts(repo_config):
        raise guard.Refuse("the run config changed the test time limits")
    return text


def validate_result(returncode, junit_path, started):
    """Exit zero, and a FRESH JUnit report with docker_it_scenarios present once and passed."""
    if returncode != 0:
        raise guard.Refuse(f"the real test run exited {returncode}")
    try:
        if os.path.getmtime(junit_path) < started:
            raise guard.Refuse("the JUnit report is older than this run")
        root = ET.parse(junit_path).getroot()
    except (OSError, ET.ParseError) as e:
        raise guard.Refuse(f"no usable JUnit report ({type(e).__name__})") from e
    cases = [c for c in root.iter("testcase")
             if c.get("name") == CASE and BINARY_ID in (c.get("classname") or "")]
    if len(cases) != 1:
        raise guard.Refuse(f"{CASE} appears {len(cases)} times in the report, not once")
    bad = [c.tag for c in cases[0] if c.tag in ("skipped", "failure", "error", "flakyFailure", "flakyError",
                                                "rerunFailure", "rerunError")]
    if bad:
        raise guard.Refuse(f"{CASE} did not pass cleanly ({', '.join(bad)})")


def child_env(base, docker_config):
    """Per-child environment: no Docker host/context/API overrides, an empty private Docker config."""
    env = {k: v for k, v in base.items() if k not in DROP_ENV}
    env["DOCKER_CONFIG"] = docker_config
    return env


class Job:
    """One run. Everything that touches the world is injected so the flow is tested without Docker."""

    def __init__(self, env, repo, session, short, engine_factory, now=time.time, cancel=None,
                 platform_info=None, proc_check=None):
        self.env, self.repo, self.session, self.short = env, repo, session, short
        self.engine_factory, self.now = engine_factory, now
        self.platform_info = platform_info or (sys.platform, platform.machine())
        self.proc_check = proc_check or proc.preflight
        self.cancel = cancel or proc.Cancellation()
        self.run_id = "-".join([env.get("GITHUB_RUN_ID", "0"), env.get("GITHUB_RUN_ATTEMPT", "0"),
                                env.get("GITHUB_SHA", "0")[:12]])
        base = os.path.join(env.get("RUNNER_TEMP", "/tmp"), "docker-ci", self.run_id)
        self.dir, self.state = base, os.path.join(base, "state.json")
        self.evidence = os.path.join(repo, "docker-ci-evidence")
        self.notes = []
        self.t0 = now()  # the shared budget starts when the job is built

    def left(self, cap=None):
        """Seconds of the 35-minute runner budget still unspent (at least 1), capped by `cap`."""
        left = max(1, int(TOTAL_LIMIT - (self.now() - self.t0)))
        return min(left, cap) if cap else left

    def check(self):
        if self.cancel.requested:
            raise guard.Refuse("cancelled")

    def log(self, msg):
        self.notes.append(msg)
        print(msg, flush=True)

    def shell(self, kind):
        argv = {"ps": ["ps", "-eo", "comm="], "ip-link": ["ip", "-o", "link"],
                "ip-route": ["ip", "-4", "route", "show"]}[kind]
        out = self.short(argv, SHORT_LIMIT)
        self.check()
        return out

    def owned(self, argv, env, out, err, limit, check_rc=True):
        """A long command in its own session: sessions_safe is false from before acquisition until the
        whole session is verified drained."""
        guard.mark_sessions(self.state, safe=False)
        res = self.session(argv, env, self.repo, out, err, limit, self.cancel,
                           lambda safe: guard.mark_sessions(self.state, safe=safe))
        if res.cancelled:
            raise guard.Refuse("cancelled")
        if res.timed_out:
            raise guard.Refuse(f"{argv[0]} {argv[1]} exceeded its {limit} s limit")
        if not res.safe:
            raise guard.Refuse(f"the command's processes could not be verified gone ({res.reason})")
        if check_rc and res.returncode != 0:
            raise guard.Refuse(f"{argv[0]} {argv[1]} exited {res.returncode}")
        return res

    def run(self):
        """Returns the process exit code. The finally block always runs the cleanup."""
        ok = False
        try:  # fresh directories only: an old state or report must never be reused
            os.makedirs(self.evidence, exist_ok=False)
            os.makedirs(self.dir, mode=0o700, exist_ok=False)
        except OSError:
            print("FAILED: the run's directories already exist; refusing to reuse old evidence or state")
            return 1
        try:
            self.main_steps()
            ok = True
        except guard.Refuse as e:
            self.log(f"FAILED: {e}")
        except Exception as e:  # noqa: BLE001  any setup panic still reaches cleanup
            self.log(f"FAILED: unexpected {type(e).__name__}")
        finally:
            clean = guard.cleanup_safely(self.engine_factory(CLEANUP_LIMIT), self.state, self.run_id)
            for note in clean.notes:
                self.log("cleanup: " + note)
            self.log("cleanup ok" if clean.ok else "cleanup FAILED")
            if self.cancel.requested:  # a signal that arrived during the final drain or cleanup counts
                self.log("FAILED: cancelled during the final cleanup")
            ok = ok and clean.ok and not self.cancel.requested
            self.write_summary(ok)
        return 0 if ok else 1

    def main_steps(self):
        env = child_env(self.env, os.path.join(self.dir, "docker-config"))
        os.makedirs(env["DOCKER_CONFIG"], mode=0o700)
        guard.require_hosted(self.env, *self.platform_info)
        try:
            self.proc_check()
        except proc.ProcessError as e:
            raise guard.Refuse(str(e)) from e
        self.check()
        engine = self.engine_factory(300)
        s = guard.preflight(engine, self.state, self.run_id, self.shell)
        self.log(f"preflight ok: daemon {s['daemon_id'][:12]}, baseline {len(s['baseline_containers'])} containers")
        self.check()
        self.owned(["docker", "pull", guard.BUSYBOX], env, os.path.join(self.evidence, "pull.log"), None, self.left(PULL_LIMIT))
        guard.set_fixture_image(self.state, guard.verify_image(engine))
        self.check()
        listing = os.path.join(self.evidence, "list.json")
        self.owned(LIST_ARGS, env, listing, os.path.join(self.evidence, "list.err"), self.left())
        with open(listing) as f:
            validate_selection(f.read())
        self.log(f"selection ok: {BINARY_ID} {CASE}")
        self.check()
        junit_name = f"docker-ci-{self.run_id}.xml"
        with open(os.path.join(self.repo, ".config", "nextest.toml")) as f:
            config = make_run_config(f.read(), junit_name)
        config_path = os.path.join(self.dir, "nextest.toml")
        with open(config_path, "w") as f:
            f.write(config)
        report = os.path.join(self.repo, "target", "nextest", "default", junit_name)
        if os.path.exists(report):
            raise guard.Refuse("the JUnit report path already exists before the run")
        started = self.now()
        res = self.owned(run_args(config_path), env, os.path.join(self.evidence, "test.log"), None, self.left(),
                         check_rc=False)
        validate_result(res.returncode, report, started)
        if os.path.exists(report):
            with open(report, "rb") as src, open(os.path.join(self.evidence, "junit.xml"), "wb") as dst:
                dst.write(src.read())
        self.log(f"result ok: {CASE} passed once in a fresh report")

    def cleanup_only(self):
        """The `--cleanup-state` entry point: the idempotent safety-net cleanup, exit code returned."""
        try:
            guard.require_hosted(self.env, *self.platform_info)
        except guard.Refuse as e:
            print(f"FAILED: {e}")
            return 1
        res = guard.cleanup_safely(self.engine_factory(CLEANUP_LIMIT), self.state, self.run_id)
        for note in res.notes:
            print("cleanup: " + note)
        if self.cancel.requested:
            print("FAILED: cancelled during the cleanup")
        return 0 if res.ok and not self.cancel.requested else 1

    def write_summary(self, ok):
        import json
        with open(os.path.join(self.evidence, "summary.json"), "w") as f:
            json.dump({"run_id": self.run_id, "ok": ok, "notes": self.notes}, f, indent=1)


def run_short(argv, limit):
    """A short helper command: bounded, output returned, owning only its direct child. Deferred
    signals (flag-only handlers) cannot raise through it."""
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=limit, check=True).stdout
    except (subprocess.SubprocessError, OSError) as e:
        raise OSError(f"{argv[0]} failed: {type(e).__name__}") from e


def real_session(argv, env, cwd, out, err, limit, cancel, on_drained):
    return proc.run_session(argv, env=env, cwd=cwd, log_path=out, timeout=limit, cancel=cancel, err_path=err,
                            on_drained=on_drained)


def main(argv):
    mode = argv[1] if len(argv) > 1 else ""
    if mode not in ("run", "--cleanup-state"):
        print(__doc__)
        return 2
    repo = os.getcwd()
    env = dict(os.environ)
    with proc.Cancellation() as cancel:  # installed before any child exists, in both entry points
        job = Job(env, repo, real_session, run_short, lambda budget: guard.Engine(deadline=guard.Deadline(budget)),
                  cancel=cancel)
        if mode == "run":
            return job.run()
        return job.cleanup_only()


if __name__ == "__main__":
    sys.exit(main(sys.argv))

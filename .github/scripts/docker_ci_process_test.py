"""Tests for docker_ci_process: identity-bound session ownership and scoped cancellation (SPA-336).

Hermetic tests drive the session logic through a fake process table, so they run anywhere. The live
tests at the end start real processes and run only on Linux; they are skipped on other platforms.
Run: python3 -m unittest discover -s .github/scripts -p 'docker_ci*_test.py'
"""

import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import docker_ci_process as proc  # noqa: E402

LINUX = sys.platform.startswith("linux")


class FakeTable:
    """A fake process table: processes by pid, each with a session, a start time and a liveness.

    pidfds are opaque numbers bound to the process that held the pid when `pidfd_open` ran. `kill`
    does not exist on purpose: the only way to signal is through a bound pidfd."""

    def __init__(self):
        self.procs = {}  # pid -> dict(session, start, alive, term_ignored, name)
        self.fds = {}  # fd -> (pid, start)
        self.next_fd = 100
        self.sent = []  # (name, signal)
        self.leader_alive = True
        self.reaped = False
        self.on_pidfd_open = None  # hook to race the table between scan and open

    def add(self, pid, session, start, name, term_ignored=False):
        self.procs[pid] = {"session": session, "start": start, "alive": True,
                           "term_ignored": term_ignored, "name": name}

    # -- the Ops seam
    def members(self, sid):
        return [proc.Member(pid, p["start"]) for pid, p in sorted(self.procs.items())
                if p["alive"] and p["session"] == sid]

    def stat(self, pid):
        p = self.procs.get(pid)
        return (p["session"], p["start"]) if p and p["alive"] else None

    def pidfd_open(self, pid):
        if self.on_pidfd_open:
            self.on_pidfd_open(pid)
        p = self.procs.get(pid)
        if not p or not p["alive"]:
            raise ProcessLookupError(pid)
        fd = self.next_fd
        self.next_fd += 1
        self.fds[fd] = (pid, p["start"])
        return fd

    def pidfd_send(self, fd, sig):
        pid, start = self.fds[fd]
        p = self.procs.get(pid)
        if not p or not p["alive"] or p["start"] != start:
            raise ProcessLookupError(pid)  # the process the descriptor named is gone
        self.sent.append((p["name"], sig))
        if sig == signal.SIGKILL or (sig == signal.SIGTERM and not p["term_ignored"]):
            p["alive"] = False

    def pidfd_close(self, fd):
        self.fds.pop(fd, None)

    def leader_exited(self, pid):
        return not self.procs[pid]["alive"]

    def reap(self, pid):
        self.reaped = True


def drain(table, sid, *, clock=None, **kw):
    ops = proc.Ops(members=table.members, stat=table.stat, pidfd_open=table.pidfd_open,
                   pidfd_send=table.pidfd_send, pidfd_close=table.pidfd_close)
    clock = clock or FakeClock()
    return proc.drain_session(sid, ops, sleep=clock.sleep, now=clock.now, **kw)


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


class DrainTests(unittest.TestCase):
    def test_term_ends_every_member_and_reports_safe(self):
        t = FakeTable()
        t.add(10, 10, 1, "leader")
        t.add(11, 10, 2, "child")
        t.add(12, 10, 3, "grandchild")
        result = drain(t, 10)
        self.assertTrue(result.safe, result)
        self.assertEqual(t.members(10), [])
        self.assertEqual({s for _, s in t.sent}, {signal.SIGTERM})

    def test_term_ignoring_member_is_killed_after_the_grace(self):
        t = FakeTable()
        t.add(10, 10, 1, "leader")
        t.add(11, 10, 2, "stubborn", term_ignored=True)
        clock = FakeClock()
        result = drain(t, 10, clock=clock)
        self.assertTrue(result.safe, result)
        self.assertIn(("stubborn", signal.SIGKILL), t.sent)
        self.assertGreaterEqual(clock.t, proc.TERM_GRACE)
        self.assertLessEqual(clock.t, proc.CLEANUP_CEILING)

    def test_a_member_in_another_session_is_never_touched(self):
        t = FakeTable()
        t.add(10, 10, 1, "leader")
        t.add(99, 99, 7, "sentinel")  # unrelated, alive
        result = drain(t, 10)
        self.assertTrue(result.safe)
        self.assertTrue(t.procs[99]["alive"])
        self.assertNotIn("sentinel", [n for n, _ in t.sent])

    def test_pid_reused_by_a_foreign_process_is_not_signalled(self):
        """Between the scan and the descriptor, a member exits and its pid goes to the sentinel."""
        t = FakeTable()
        t.add(10, 10, 1, "leader")
        t.add(11, 10, 2, "member")

        def race(pid):
            if pid == 11 and t.procs[11]["name"] == "member":
                t.procs[11] = {"session": 99, "start": 500, "alive": True,
                               "term_ignored": False, "name": "sentinel"}

        t.on_pidfd_open = race
        result = drain(t, 10)
        self.assertTrue(t.procs[11]["alive"], "the sentinel must survive")
        self.assertNotIn("sentinel", [n for n, _ in t.sent])
        self.assertTrue(result.safe, "the session itself is empty once the leader goes: " + repr(result))

    def test_pid_reused_after_the_descriptor_signals_nothing(self):
        """The descriptor names the original process; once it is gone the send fails, harmlessly."""
        t = FakeTable()
        t.add(10, 10, 1, "leader")
        t.add(11, 10, 2, "member")
        real_send = t.pidfd_send

        def send(fd, sig):
            pid, _ = t.fds[fd]
            if pid == 11 and not any(n == "sentinel" for n, _ in t.sent):
                t.procs[11] = {"session": 99, "start": 600, "alive": True,
                               "term_ignored": False, "name": "sentinel"}
            real_send(fd, sig)

        t.pidfd_send = send
        drain_ops = proc.Ops(members=t.members, stat=t.stat, pidfd_open=t.pidfd_open,
                             pidfd_send=send, pidfd_close=t.pidfd_close)
        clock = FakeClock()
        proc.drain_session(10, drain_ops, sleep=clock.sleep, now=clock.now)
        self.assertTrue(t.procs[11]["alive"])
        self.assertNotIn("sentinel", [n for n, _ in t.sent])

    def test_uncertain_inventory_is_unsafe_not_clean(self):
        t = FakeTable()
        t.add(10, 10, 1, "leader")

        def broken(_sid):
            raise OSError("/proc unreadable")

        ops = proc.Ops(members=broken, stat=t.stat, pidfd_open=t.pidfd_open,
                       pidfd_send=t.pidfd_send, pidfd_close=t.pidfd_close)
        clock = FakeClock()
        result = proc.drain_session(10, ops, sleep=clock.sleep, now=clock.now)
        self.assertFalse(result.safe)
        self.assertIn("inventory", result.reason)

    def test_survivors_at_the_ceiling_are_unsafe(self):
        t = FakeTable()
        t.add(10, 10, 1, "leader")
        t.add(11, 10, 2, "immortal")
        real = t.pidfd_send

        def send(fd, sig):  # even SIGKILL does not end it (a stuck process)
            pid, _ = t.fds[fd]
            if pid == 11:
                t.sent.append(("immortal", sig))
                return
            real(fd, sig)

        ops = proc.Ops(members=t.members, stat=t.stat, pidfd_open=t.pidfd_open,
                       pidfd_send=send, pidfd_close=t.pidfd_close)
        clock = FakeClock()
        result = proc.drain_session(10, ops, sleep=clock.sleep, now=clock.now)
        self.assertFalse(result.safe)
        self.assertLessEqual(clock.t, proc.CLEANUP_CEILING + proc.POLL)


class SessionReportTests(unittest.TestCase):
    def test_a_launch_failure_reports_nothing_left_to_drain(self):
        verdicts = []
        with tempfile.TemporaryDirectory() as tmp, proc.Cancellation() as c:
            with self.assertRaises(OSError):
                proc.run_session(["/definitely/not/a/program"], env={}, cwd=tmp,
                                 log_path=os.path.join(tmp, "o.log"), timeout=5, cancel=c,
                                 ops=proc.Ops(None, None, None, None, None), on_drained=verdicts.append)
        self.assertEqual(verdicts, [True])


class CancelDuringDrainTests(unittest.TestCase):
    def test_a_request_that_arrives_while_the_session_drains_is_reported(self):
        """The leader has already exited; the signal lands during the drain. The result must say cancelled."""
        with tempfile.TemporaryDirectory() as tmp, proc.Cancellation() as c:
            def members(_sid):
                c.requested = True  # what the flag-only handler does when SIGTERM arrives now
                return []
            ops = proc.Ops(members=members, stat=lambda _p: None, pidfd_open=None, pidfd_send=None,
                           pidfd_close=None)
            r = proc.run_session([sys.executable, "-c", "pass"], env=dict(os.environ), cwd=tmp,
                                 log_path=os.path.join(tmp, "o.log"), timeout=30, cancel=c, ops=ops,
                                 leader_exited=lambda _sid: True)
        self.assertTrue(r.cancelled, r)
        self.assertTrue(r.safe)


class CancellationTests(unittest.TestCase):
    def test_handlers_only_set_a_flag_and_are_restored(self):
        before = (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT))
        with proc.Cancellation() as c:
            self.assertFalse(c.requested)
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(0.05)
            self.assertTrue(c.requested)
            os.kill(os.getpid(), signal.SIGINT)  # a repeat must not raise
            time.sleep(0.05)
            self.assertTrue(c.requested)
        after = (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT))
        self.assertEqual(before, after)

    def test_preflight_refuses_a_non_default_sigchld(self):
        with self.assertRaises(proc.ProcessError):
            proc.preflight(platform="linux", sigchld=lambda: signal.SIG_IGN, has=lambda _n: True)

    def test_preflight_refuses_missing_pidfd_support_and_other_platforms(self):
        with self.assertRaises(proc.ProcessError):
            proc.preflight(platform="darwin", sigchld=lambda: signal.SIG_DFL, has=lambda _n: True)
        with self.assertRaises(proc.ProcessError):
            proc.preflight(platform="linux", sigchld=lambda: signal.SIG_DFL, has=lambda n: n != "pidfd_open")
        proc.preflight(platform="linux", sigchld=lambda: signal.SIG_DFL, has=lambda _n: True)


@unittest.skipUnless(LINUX, "live process fixtures need Linux pidfd support")
class LiveTests(unittest.TestCase):
    """Real processes. The sentinel lives in its own session and must survive everything."""

    def setUp(self):
        proc.preflight()
        self.tmp = tempfile.mkdtemp(prefix="docker-ci-live-")
        self.sentinel = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"],
                                         start_new_session=True)
        self.addCleanup(self._kill_sentinel)

    def _kill_sentinel(self):
        self.sentinel.kill()
        self.sentinel.wait()

    def _script(self, body):
        path = os.path.join(self.tmp, "child.py")
        with open(path, "w") as f:
            f.write(body)
        return [sys.executable, path]

    def _run(self, body, timeout=30, cancel=None):
        log = os.path.join(self.tmp, "out.log")
        with proc.Cancellation() as c:
            return proc.run_session(self._script(body), env=dict(os.environ), cwd=self.tmp,
                                    log_path=log, timeout=timeout, cancel=cancel or c)

    def test_normal_exit_drains_and_returns_the_code(self):
        r = self._run("import sys; sys.exit(3)")
        self.assertEqual(r.returncode, 3)
        self.assertTrue(r.safe)
        self.assertIsNone(self.sentinel.poll())

    def test_parent_exits_first_but_descendants_in_other_groups_are_drained(self):
        ready = os.path.join(self.tmp, "ready")
        body = f"""
import os, subprocess, sys, time
kids = [subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"], process_group=0)
        for _ in range(2)]
open({ready!r}, "w").write(" ".join(str(k.pid) for k in kids))
sys.exit(0)
"""
        r = self._run(body)
        self.assertTrue(r.safe, r)
        pids = [int(x) for x in open(ready).read().split()]
        time.sleep(0.2)
        for pid in pids:
            self.assertFalse(os.path.exists(f"/proc/{pid}") and open(f"/proc/{pid}/stat").read().split()[2] != "Z",
                             f"{pid} survived")
        self.assertIsNone(self.sentinel.poll())

    def test_timeout_kills_the_term_ignoring_tree(self):
        body = """
import signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
time.sleep(600)
"""
        t0 = time.time()
        r = self._run(body, timeout=1)
        self.assertTrue(r.timed_out)
        self.assertTrue(r.safe, r)
        self.assertLess(time.time() - t0, 30)
        self.assertIsNone(self.sentinel.poll())

    def test_a_signal_to_the_runner_cancels_and_drains(self):
        body = "import time; time.sleep(600)"
        with proc.Cancellation() as c:
            def later():
                time.sleep(0.5)
                os.kill(os.getpid(), signal.SIGTERM)
            import threading
            threading.Thread(target=later, daemon=True).start()
            r = proc.run_session(self._script(body), env=dict(os.environ), cwd=self.tmp,
                                 log_path=os.path.join(self.tmp, "out.log"), timeout=30, cancel=c)
        self.assertTrue(r.cancelled)
        self.assertTrue(r.safe, r)
        self.assertIsNone(self.sentinel.poll())


if __name__ == "__main__":
    unittest.main()

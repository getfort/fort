"""Linux process-session ownership and scoped cancellation for the Docker CI job (SPA-336).

A long command (the cargo build, nextest, the image pull) runs as the leader of its own session.
Everything it starts, including nextest's separate process groups, stays in that session, so the
session id is the ownership boundary. The leader is kept unreaped until the whole session is
verified empty, so its pid, which is the session id, cannot be recycled meanwhile.

Signals go only through pidfds, never through a numeric pid: a member's pidfd is acquired first and
the member's session and start time are checked afterwards, so a pid that was recycled into an
unrelated process is rejected, and a process that exits after the check is not replaced under us.
Standard library only; Linux only (the real entry points refuse any other platform).
"""

import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field

TERM_GRACE = 2.0  # seconds between SIGTERM and SIGKILL
CLEANUP_CEILING = 10.0  # the most a drain may take
POLL = 0.05  # cancellation and exit are checked at least this often


class ProcessError(Exception):
    """The platform cannot give the guarantees this module promises, or ownership is uncertain."""


@dataclass(frozen=True)
class Member:
    pid: int
    start: int  # /proc/<pid>/stat starttime: with the pid it names one process


@dataclass
class Ops:
    """The operating-system seam. Hermetic tests inject a fake process table here."""

    members: object  # (session_id) -> list[Member]; raises OSError when the inventory is uncertain
    stat: object  # (pid) -> (session_id, start) | None
    pidfd_open: object  # (pid) -> fd; ProcessLookupError when gone
    pidfd_send: object  # (fd, signum) -> None; ProcessLookupError when gone
    pidfd_close: object  # (fd) -> None


@dataclass
class DrainResult:
    safe: bool
    reason: str = ""
    leftover: list = field(default_factory=list)


@dataclass
class SessionResult:
    returncode: object  # int, or None when the leader could not be reaped safely
    timed_out: bool = False
    cancelled: bool = False
    safe: bool = True
    reason: str = ""


def _real_has(name):
    return hasattr(os, name) or hasattr(signal, name)


def preflight(platform=None, sigchld=None, has=None):
    """Refuse before any command is launched unless this host gives pidfd and WNOWAIT semantics."""
    platform = platform or sys.platform
    sigchld = sigchld or (lambda: signal.getsignal(signal.SIGCHLD))
    probe_kernel = has is None
    has = has or _real_has
    if not platform.startswith("linux"):
        raise ProcessError(f"session ownership needs Linux, not {platform}")
    for name in ("pidfd_open", "pidfd_send_signal", "waitid", "WNOWAIT"):
        if not has(name):
            raise ProcessError(f"this Python/OS has no {name}")
    if sigchld() != signal.SIG_DFL:
        raise ProcessError("SIGCHLD does not have its default handler")
    if probe_kernel:
        try:
            os.close(os.pidfd_open(os.getpid()))
        except OSError as e:
            raise ProcessError(f"the kernel refused a pidfd: {e}") from e


class Cancellation:
    """Scoped SIGTERM/SIGINT handling. The handlers only set a flag: no locks, no exceptions, so a
    signal during any setup or cleanup step cannot unwind through it. Previous handlers return on exit."""

    def __init__(self):
        self.requested = False
        self._previous = {}

    def _handler(self, _signum, _frame):
        self.requested = True

    def __enter__(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            self._previous[sig] = signal.signal(sig, self._handler)
        return self

    def __exit__(self, *_exc):
        for sig, prev in self._previous.items():
            signal.signal(sig, prev)
        return False


# ---------------------------------------------------------------------------- the /proc backend


def _read_stat(pid):
    """(state, session, start) of `pid`, or None when it is gone. Other errors propagate."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            data = f.read().decode("utf-8", "replace")
    except (FileNotFoundError, ProcessLookupError):
        return None
    rest = data[data.rindex(")") + 2:].split()
    # rest[0] state, rest[3] session, rest[19] starttime (fields 3, 6 and 22 of proc(5))
    return rest[0], int(rest[3]), int(rest[19])


def _proc_members(sid):
    out = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        st = _read_stat(int(name))
        if st and st[1] == sid and st[0] not in ("Z", "X"):
            out.append(Member(int(name), st[2]))
    return out


def _proc_stat(pid):
    st = _read_stat(pid)
    return (st[1], st[2]) if st and st[0] not in ("Z", "X") else None


def linux_ops():
    return Ops(members=_proc_members, stat=_proc_stat, pidfd_open=os.pidfd_open,
               pidfd_send=signal.pidfd_send_signal, pidfd_close=os.close)


# ---------------------------------------------------------------------------- draining


def drain_session(sid, ops, sleep=time.sleep, now=time.monotonic):
    """Ends every live member of session `sid`: SIGTERM, then SIGKILL after the grace, until none is
    left or the ceiling passes. Safe only when a final inventory was empty; anything uncertain is
    reported unsafe. Never signals a pid it has not bound to a pidfd and re-validated."""
    start = now()
    held = {}  # (pid, start) -> fd
    termed = set()
    try:
        while True:
            try:
                members = ops.members(sid)
            except OSError as e:
                return DrainResult(False, f"inventory failed: {e}")
            if not members:
                return DrainResult(True)
            elapsed = now() - start
            if elapsed >= CLEANUP_CEILING:
                return DrainResult(False, "members survived the cleanup ceiling",
                                   [m.pid for m in members])
            for m in members:
                key = (m.pid, m.start)
                if key not in held:
                    try:
                        fd = ops.pidfd_open(m.pid)
                    except ProcessLookupError:
                        continue
                    except OSError as e:
                        return DrainResult(False, f"identity uncertain, pidfd_open failed: {e}",
                                           [m.pid])
                    # Validate membership only AFTER the descriptor is held (pid-reuse safe).
                    try:
                        seen = ops.stat(m.pid)
                    except OSError as e:
                        ops.pidfd_close(fd)
                        return DrainResult(False, f"identity uncertain, stat failed: {e}", [m.pid])
                    if seen != (sid, m.start):
                        ops.pidfd_close(fd)
                        continue
                    held[key] = fd
                if elapsed >= TERM_GRACE:
                    sig = signal.SIGKILL
                elif key in termed:
                    continue
                else:
                    sig = signal.SIGTERM
                    termed.add(key)
                try:
                    ops.pidfd_send(held[key], sig)
                except ProcessLookupError:
                    pass
                except OSError as e:
                    return DrainResult(False, f"signal failed: {e}", [m.pid])
            sleep(POLL)
    finally:
        for fd in held.values():
            try:
                ops.pidfd_close(fd)
            except OSError:
                pass


class _same:
    """Context manager handing back an already-open file (stderr into the same log)."""

    def __init__(self, f):
        self.f = f

    def __enter__(self):
        return self.f

    def __exit__(self, *_exc):
        return False


def _leader_exited(pid):
    """True once the direct child has exited, without reaping it (the zombie keeps its pid)."""
    try:
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return True


def run_session(argv, *, env, cwd, log_path, timeout, cancel, ops=None, poll=POLL, err_path=None,
                on_drained=None, leader_exited=None):
    """Runs `argv` as a session leader with stdout appended to `log_path` (and stderr to `err_path`,
    or to the same file). Returns when the leader exited, the timeout passed or cancellation was
    requested, after draining the whole session. `on_drained(safe)` is told the verdict on every
    path, including an exception, so a caller's durable "sessions unsafe" flag never outlives a
    session that was in fact verified gone."""
    ops = ops or linux_ops()
    leader_exited = leader_exited or _leader_exited
    with open(log_path, "ab") as log, open(err_path, "ab") if err_path else _same(log) as err:
        try:
            child = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=log,
                                     stderr=err, start_new_session=True)
        except BaseException:
            if on_drained:
                on_drained(True)  # no process exists, so nothing is left to drain
            raise
    sid = child.pid
    deadline = time.monotonic() + timeout
    timed_out = cancelled = False
    drain = DrainResult(False, "drain did not run")
    try:
        while True:
            if cancel.requested:
                cancelled = True
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
            if leader_exited(sid):
                break
            time.sleep(poll)
    finally:
        # Runs for every exit, including an exception in the loop: the session is always drained.
        drain = drain_session(sid, ops)
        if on_drained:
            on_drained(drain.safe)
    if cancel.requested:  # a request that arrived during the drain still counts
        cancelled = True
    rc = None
    if drain.safe:
        rc = child.wait()  # only now is the leader reaped and its pid released
    return SessionResult(rc, timed_out, cancelled, drain.safe, drain.reason)

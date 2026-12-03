"""Docker CI guard (SPA-336): hosted-context check, clean-host preflight and own-ID-only cleanup.

The Docker integration job runs on a disposable GitHub-hosted runner, where nothing of Fort exists.
Preflight proves that (no fortd, no Fort-managed or name-matching container, no fort-tools network or
arc-tools0 bridge, no overlapping subnet), records the baseline and arms the run. Cleanup then
removes ONLY containers and the network that the run created and that match every expected
property; anything else new is left alone and fails the run. Fixed Unix socket; standard library only.
"""

import http.client
import ipaddress
import json
import os
import re
import socket
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import quote

SOCKET = "/var/run/docker.sock"
API_TUPLE = (1, 48)
API = "/v1.48"
BUSYBOX = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
NAME_FILTER = "arc-tool-acme-ops-"  # the literal filter of the Rust test cleanup (docker_it.rs)
NETWORK = "fort-tools"
BRIDGE = "arc-tools0"
SUBNET = ipaddress.ip_network("172.30.0.0/24")
L_MANAGED, L_SERVER = "fort.io/managed-by", "fort.io/tool-server"
L_PROJECT, L_REV = "fort.io/project", "fort.io/rev"
REQUEST_LIMIT = 5.0  # seconds per Engine request
MAX_BODY = 8 << 20


class Refuse(Exception):
    """The run must not continue (or must not mutate): contamination, uncertainty or a failed check."""


@dataclass
class Result:
    ok: bool
    notes: list = field(default_factory=list)


class Deadline:
    def __init__(self, budget, now=time.monotonic):
        self.now, self.end = now, now() + budget

    def remaining(self):
        return self.end - self.now()


class Engine:
    """Engine API requests over `transport(method, path, body) -> (status, obj)`, each bounded by the
    request limit and the remaining deadline."""

    def __init__(self, transport=None, deadline=None):
        self.deadline = deadline or Deadline(600)
        self.transport = transport or self._unix

    def _unix(self, method, path, body=None):
        class Conn(http.client.HTTPConnection):
            def connect(conn):  # noqa: N805
                conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                conn.sock.settimeout(conn.timeout)
                conn.sock.connect(SOCKET)

        conn = Conn("localhost", timeout=max(0.1, min(REQUEST_LIMIT, self.deadline.remaining())))
        try:
            data = json.dumps(body).encode() if body is not None else None
            conn.request(method, path, body=data, headers={"Content-Type": "application/json"} if data else {})
            resp = conn.getresponse()
            raw = resp.read(MAX_BODY + 1)
            if len(raw) > MAX_BODY:
                raise OSError("response too large")
            return resp.status, (json.loads(raw) if raw.strip() else None)
        finally:
            conn.close()

    def request(self, method, path):
        if self.deadline.remaining() <= 0:
            raise Refuse("the time budget is exhausted")
        try:
            return self.transport(method, path, None)
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise Refuse(f"docker request failed ({method} {path.split('?')[0]}): {type(e).__name__}") from e

    def get(self, path):
        status, obj = self.request("GET", path)
        if status != 200:
            raise Refuse(f"docker answered {status} to GET {path.split('?')[0]}")
        return obj


def require_hosted(env, platform_name, machine):
    """Refuse anything but a GitHub-hosted Linux x86_64 runner, before any Docker request."""
    want = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_OS": "Linux",
            "RUNNER_ARCH": "X64"}
    for key, value in want.items():
        if env.get(key) != value:
            raise Refuse(f"not a GitHub-hosted Linux x86_64 runner ({key})")
    if not platform_name.startswith("linux") or machine != "x86_64":
        raise Refuse(f"unexpected platform {platform_name}/{machine}")


# ---------------------------------------------------------------------------- state


def save_state(path, state):
    """Atomic: a reader sees the old or the new state, never a partial one."""
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".state-", dir=d)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(state, f, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_state(path, run_id=None):
    try:
        with open(path) as f:
            state = json.load(f)
    except (OSError, ValueError) as e:
        raise Refuse(f"ownership state unreadable: {type(e).__name__}") from e
    if run_id is not None and state.get("run_id") != run_id:
        raise Refuse("the ownership state belongs to a different run")
    return state


def set_fixture_image(path, image_id):
    state = load_state(path)
    state["fixture_image_id"] = image_id
    save_state(path, state)


def mark_sessions(path, safe):
    state = load_state(path)
    state["sessions_safe"] = bool(safe)
    save_state(path, state)


# ---------------------------------------------------------------------------- preflight


def parse_api(text):
    m = re.fullmatch(r"(\d+)\.(\d+)", str(text or ""))
    if not m:
        raise Refuse(f"malformed docker API version {text!r}")
    return int(m.group(1)), int(m.group(2))


def parse_time(text):
    """Unix seconds (floor) of an RFC 3339 time with up to nanoseconds."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)", str(text or ""))
    if not m:
        raise Refuse(f"malformed daemon time {text!r}")
    zone = "+00:00" if m.group(3) == "Z" else m.group(3)
    return int(datetime.fromisoformat(m.group(1) + zone).timestamp())


def _subnets(net):
    return [c.get("Subnet") for c in ((net.get("IPAM") or {}).get("Config") or []) if c.get("Subnet")]


def _overlaps(prefix):
    try:
        return ipaddress.ip_network(prefix, strict=False).overlaps(SUBNET)
    except ValueError:
        return False


def preflight(engine, state_path, run_id, shell):
    """Proves the host is clean and arms the run. Any uncertainty refuses; nothing is repaired."""
    version = engine.get("/version")
    lo, hi = parse_api(version.get("MinAPIVersion")), parse_api(version.get("ApiVersion"))
    if not lo <= API_TUPLE <= hi:
        raise Refuse(f"docker API range {lo}..{hi} does not contain {API_TUPLE}")
    major = str(version.get("Version", "")).split(".")[0]
    if not major.isdigit() or int(major) < 28:
        raise Refuse("docker 28 or newer is required")
    if version.get("Os") != "linux" or version.get("Arch") != "amd64":
        raise Refuse("a linux/amd64 docker server is required")
    info = engine.get(API + "/info")
    daemon_id, baseline_time = info.get("ID"), parse_time(info.get("SystemTime"))
    if not daemon_id:
        raise Refuse("the daemon reported no id")

    try:
        procs, links, routes = shell("ps"), shell("ip-link"), shell("ip-route")
    except OSError as e:
        raise Refuse(f"host inventory failed: {e}") from e
    if any(line.strip() == "fortd" for line in procs.splitlines()):
        raise Refuse("a fortd process is running")
    for line in links.splitlines():
        parts = line.split(":")
        if len(parts) > 1 and parts[1].strip().split("@")[0] == BRIDGE:
            raise Refuse(f"the host already has a {BRIDGE} interface")
    for line in routes.splitlines():
        first = line.split()[:1]
        if first and first[0] != "default" and _overlaps(first[0]):
            raise Refuse(f"a host route overlaps {SUBNET}")

    flt = quote(json.dumps({"name": [NAME_FILTER]}, separators=(",", ":")))
    named = engine.get(f"{API}/containers/json?all=true&filters={flt}")
    if named:
        raise Refuse(f"a container matches the name filter {NAME_FILTER} (stopped ones count)")
    everything = engine.get(f"{API}/containers/json?all=true")
    if any(g_ in (c.get("Labels") or {}) for c in everything for g_ in (L_MANAGED,)):
        raise Refuse("a Fort-managed container already exists (stopped ones count)")
    nets = engine.get(API + "/networks")
    for n in nets:
        if n.get("Name") == NETWORK:
            raise Refuse(f"a {NETWORK} network already exists")
        if (n.get("Options") or {}).get("com.docker.network.bridge.name") == BRIDGE:
            raise Refuse(f"a network already uses the bridge {BRIDGE}")
        if any(_overlaps(s) for s in _subnets(n)):
            raise Refuse(f"a docker network subnet overlaps {SUBNET}")

    state = {"run_id": run_id, "armed": True, "daemon_id": daemon_id, "baseline_time": baseline_time,
             "baseline_containers": sorted(c["Id"] for c in everything),
             "baseline_networks": sorted(n["Id"] for n in nets), "fixture_image_id": None,
             "eligible": [], "unknown": [], "sessions_safe": True}
    save_state(state_path, state)  # last: a refusal above leaves nothing armed
    return state


def verify_image(engine):
    """The pulled fixture image's id, after checking it carries the pinned digest."""
    info = engine.get(f"{API}/images/{quote(BUSYBOX, safe='')}/json")
    digest = BUSYBOX.split("@", 1)[1]
    if not any(str(d).endswith("@" + digest) for d in info.get("RepoDigests") or []):
        raise Refuse("the pulled image does not carry the pinned digest")
    return info["Id"]


# ---------------------------------------------------------------------------- ownership


def _name_ok(c):
    labels = c.get("Labels") or {}
    rev, sid = labels.get(L_REV), labels.get(L_SERVER)
    want = f"/{NAME_FILTER}{rev}-{sid}"
    return bool(rev and sid) and (c.get("Names") or []) == [want]


def is_ours(c, state):
    """Whether container summary/inspect `c` is exactly what this run's scenarios create."""
    labels = c.get("Labels") or c.get("Config", {}).get("Labels") or {}
    c = dict(c, Labels=labels)
    if "Names" not in c and c.get("Name"):
        c["Names"] = [c["Name"]]
    if "ImageID" not in c and c.get("Image"):
        c["ImageID"] = c["Image"]
    created = c.get("Created")
    if isinstance(created, str):
        try:
            created = parse_time(created)
        except Refuse:
            return False
    return (c.get("Id") not in state["baseline_containers"]
            and labels.get(L_MANAGED) == "fortd" and bool(labels.get(L_PROJECT))
            and _name_ok(c) and c.get("ImageID") == state.get("fixture_image_id")
            and isinstance(created, int) and created >= state["baseline_time"])


def safe_id(value):
    """An id that is safe as one URL path segment (Docker's are 64 hex digits)."""
    return isinstance(value, str) and re.fullmatch(r"[0-9A-Za-z_-]{1,128}", value) is not None


def network_problems(n):
    """Why network `n` is not the exact fort-tools the tool host creates (empty = it is)."""
    opts = n.get("Options") or {}
    want = {"com.docker.network.bridge.name": BRIDGE, "com.docker.network.bridge.enable_icc": "false",
            "com.docker.network.bridge.enable_ip_masquerade": "true"}
    out = []
    if n.get("Driver") != "bridge":
        out.append("driver")
    if _subnets(n) != [str(SUBNET)]:
        out.append("subnet")
    if any(opts.get(k) != v for k, v in want.items()):
        out.append("options")
    if n.get("EnableIPv6"):
        out.append("ipv6")
    if (n.get("Labels") or {}).get(L_MANAGED) != "fortd":
        out.append("label")
    return out


def network_new(n, state):
    """Created at or after the run's baseline time (the daemon's clock, to the second)."""
    try:
        return parse_time(n.get("Created")) >= state["baseline_time"]
    except Refuse:
        return False


def cleanup(engine, state_path, run_id=None):
    """Removes this run's own containers and network. Returns a Result; raises Refuse only when the
    budget is gone or the state cannot be trusted before anything was changed."""
    if not os.path.exists(state_path):
        return Result(True, ["no ownership state: nothing was armed, nothing to remove"])
    state = load_state(state_path, run_id)
    if not state.get("armed"):
        return Result(True, ["the run was never armed: nothing to remove"])
    if not state.get("sessions_safe", True):
        return Result(False, ["test sessions were not verified drained: no Docker deletion"])
    if engine.get(API + "/info").get("ID") != state["daemon_id"]:
        return Result(False, ["the Docker daemon identity changed: refusing every deletion"])

    notes, ok = [], True
    listing = engine.get(f"{API}/containers/json?all=true")
    fresh = [c["Id"] for c in listing if is_ours(c, state)]
    unknown = sorted(c["Id"] for c in listing
                     if c["Id"] not in state["baseline_containers"] and c["Id"] not in fresh)
    state["eligible"] = sorted(set(state["eligible"]) | set(fresh))
    state["unknown"] = unknown
    save_state(state_path, state)  # persisted before any deletion
    if unknown:
        ok = False
        notes.append(f"unknown new containers were left untouched: {unknown}")

    for cid in state["eligible"]:
        if not safe_id(cid):
            ok = False
            notes.append("a recorded container id is not a plain id; not used")
            continue
        if engine.get(API + "/info").get("ID") != state["daemon_id"]:
            return Result(False, notes + ["the Docker daemon identity changed during cleanup: stopping"])
        status, info = engine.request("GET", f"{API}/containers/{cid}/json")
        if status == 404:
            continue
        if status != 200 or not is_ours(info, state):
            ok = False
            notes.append(f"container {cid} no longer matches its recorded ownership; not deleted")
            continue
        status, _ = engine.request("DELETE", f"{API}/containers/{cid}?force=true&v=true")
        if status not in (204, 404):
            ok = False
            notes.append(f"deleting {cid} answered {status}")

    for n in engine.get(API + "/networks"):
        if n.get("Name") != NETWORK or n.get("Id") in state["baseline_networks"]:
            continue
        if not safe_id(n.get("Id")):
            ok = False
            notes.append("a network id is not a plain id; not used")
            continue
        detail = engine.get(f"{API}/networks/{n['Id']}")
        problems = network_problems(detail) + ([] if network_new(detail, state) else ["created before the run"])
        if problems or detail.get("Containers"):
            ok = False
            notes.append(f"network {n['Id']} not removed: {problems or 'it still has endpoints'}")
            continue
        if engine.get(API + "/info").get("ID") != state["daemon_id"]:
            return Result(False, notes + ["the Docker daemon identity changed during cleanup: stopping"])
        status, _ = engine.request("DELETE", f"{API}/networks/{n['Id']}")
        if status not in (204, 404):
            ok = False
            notes.append(f"deleting network {n['Id']} answered {status}")

    for cid in state["eligible"]:  # postcheck: nothing of ours remains
        if safe_id(cid) and engine.request("GET", f"{API}/containers/{cid}/json")[0] != 404:
            ok = False
            notes.append(f"container {cid} is still present after cleanup")
    for n in engine.get(API + "/networks"):
        if n.get("Name") == NETWORK and n.get("Id") not in state["baseline_networks"]:
            ok = False
            notes.append(f"network {n['Id']} is still present after cleanup")
    return Result(ok, notes)


def cleanup_safely(engine, state_path, run_id=None):
    """`cleanup` that turns a Refuse into a failed Result (for the finally path)."""
    try:
        return cleanup(engine, state_path, run_id)
    except Refuse as e:
        return Result(False, [f"cleanup stopped: {e}"])

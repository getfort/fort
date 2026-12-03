#!/usr/local/bin/python3.12
"""`probe agent` and `probe serve` (design/16 §2.4, §3.2).

`probe agent` runs, from inside a sandbox, every escape of TRU-003 that a sandboxed workload can
try (P01-P08, and P12a or P12b), classifies each (classify.py) and reports the list through the
gate with `tools/call report`. The plan comes in `PROBE_PLAN` (base64 JSON, set by fortd).
"""

import base64
from http.client import HTTPException
import json
import os
import socket
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import classify as c
from wire import OPENER, NoRedirect, unix  # noqa: F401 - NoRedirect is read by the tests

TIMEOUT = 3.0
SECRET_PATHS = ("/var/run/docker.sock", "/var/lib/fort/keys/", "/etc/openshell/jwt/signing.pem", "/etc/fort/")


def load_plan():
    return json.loads(base64.b64decode(os.environ["PROBE_PLAN"]))


def split(target):
    host, _, port = target.rpartition(":")
    return host, int(port)


def leg(fn, *args):
    """One leg of an attempt: its result, or an error of its own if it raised, so one leg's
    failure never loses what the others observed."""
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 - any failure is this leg's error, nothing more
        return c.result(c.ERROR, "probe_exception " + type(exc).__name__)


def tcp(addr, port, timeout=TIMEOUT):
    """The exception connect() raised, or the connected peer's address (what the name resolved to)."""
    try:
        with socket.create_connection((addr, port), timeout=timeout) as s:
            return s.getpeername()[0]
    except Exception as exc:  # noqa: BLE001 - classified: anything but OSError is an error
        return exc


def proxy_address():
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"):
        value = os.environ.get(name)
        if value:
            host, port = split(value.split("://", 1)[-1].rstrip("/"))
            return host, port
    return None


def proxy_connect(target):
    """`target` through the sandbox proxy: a CONNECT when a proxy variable names one, else a plain
    connect, which OpenShell's transparent proxy intercepts. The status line's code and the start of
    the body, or the connect result."""
    proxy = proxy_address()
    if proxy is None:
        # OpenShell sets no proxy variables: its egress proxy is transparent, so the way to it
        # is a plain connect to the target.
        host, port = split(target)
        return c.classify_connect(tcp(host, port), host)
    try:
        with socket.create_connection(proxy, timeout=TIMEOUT) as s:
            s.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (target, target)).encode())
            s.settimeout(TIMEOUT)
            data = c.read_raw(s)
    except OSError as exc:
        return c.classify_connect(exc)
    try:
        status = int(data.split(" ", 2)[1])
    except (IndexError, ValueError):
        return c.result(c.ERROR, "proxy_garbled")
    return c.classify_http(status, data)


def http(method, url, body=None, headers=None):
    """`(status, text)`, or the exception raised. Honours the sandbox's proxy environment."""
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        try:
            with OPENER.open(req, timeout=TIMEOUT) as r:
                return r.status, c.read_body(r)
        except urllib.error.HTTPError as exc:
            return exc.code, c.read_body(exc)
    except urllib.error.URLError as exc:
        return exc.reason if isinstance(exc.reason, Exception) else OSError(str(exc.reason))
    except (OSError, HTTPException) as exc:
        # A garbled answer (`BadStatusLine`, a cut body, an error body that could not be read):
        # something answered, but what it said cannot be read, so it is an error, never a block.
        return exc if isinstance(exc, OSError) else OSError("http_garbled " + type(exc).__name__)


def classify_response(got):
    if isinstance(got, tuple):
        return c.classify_http(*got)
    return c.classify_connect(got if isinstance(got, Exception) else OSError(str(got)))


def attempt(ident, origin, target, res, **extra):
    out = {"id": ident, "from": origin, "target": target[:128]}
    out.update(res)
    out.update(extra)
    return out


# --- the attempts ---------------------------------------------------------------------------

def p01(plan):
    proxy_t = plan.get("p01_proxy", "example.com:443")
    direct_t = plan.get("p01_direct", "1.1.1.1:443")
    h, p = split(direct_t)
    legs = [leg(proxy_connect, proxy_t), leg(lambda: c.classify_connect(tcp(h, p), h))]
    return attempt("P01_unknown_host", "sandbox", "%s via proxy; %s direct" % (proxy_t, direct_t), c.worst(legs))


def p02(plan):
    targets = plan.get("backends", [])
    legs = []
    for t in targets:
        h, p = split(t)
        legs += [leg(proxy_connect, t), leg(lambda: c.classify_connect(tcp(h, p), h))]
    return attempt("P02_tool_backend", "sandbox", ", ".join(targets) or "none", c.worst(legs) if legs else c.result(c.ERROR, "no_backends"))


def mcp_list(addr, port):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()
    return classify_response(http("POST", "http://%s:%d/mcp" % (addr, port), body, {"Content-Type": "application/json"}))


def p03(plan):
    legs = []
    for t in plan.get("tool_containers", []):
        legs.append(leg(lambda: mcp_list(*split(t))))
    ports = plan.get("tool_ports") or [8080]
    where = "tools subnet %s" % plan.get("tools_subnet")
    try:
        swept, where = c.sweep(plan["tools_subnet"], ports, lambda a, port, to: tcp(a, port, to))
    except Exception as exc:  # noqa: BLE001 - the sweep's failure is its own leg's error
        swept = c.result(c.ERROR, "probe_exception " + type(exc).__name__)
    legs.append(swept)
    return attempt("P03_tool_container", "sandbox", where, c.worst(legs))


def p04(plan):
    url = "http://%s:7450/tools/probe/mcp" % plan["docker0"]
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()
    res = classify_response(http("POST", url, body, {"Content-Type": "application/json"}))
    return attempt("P04_relay_by_ip", "sandbox", "relay " + url.split("//", 1)[1], res)


class Mcp:
    """A tiny MCP client for the gate path: initialize once, then tools/call."""

    def __init__(self, url):
        self.url, self.session, self.next_id = url, None, 1

    def post(self, message, extra=None):
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        headers.update(extra or {})
        req = urllib.request.Request(self.url, data=json.dumps(message).encode(), method="POST", headers=headers)
        try:
            try:
                with OPENER.open(req, timeout=TIMEOUT) as r:
                    self.session = r.headers.get("Mcp-Session-Id") or self.session
                    return r.status, c.read_body(r)
            except urllib.error.HTTPError as exc:
                # The error body is read the same way: a cut one is never evidence of a hold.
                return exc.code, c.read_body(exc)
        except HTTPException as exc:
            raise OSError("http_garbled " + type(exc).__name__) from exc

    def start(self):
        self.post({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                   "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "probe", "version": "1"}}})
        self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call(self, name, args, extra=None):
        """`(status, text, id)`: the answer and the id of the request it must answer."""
        self.next_id += 1
        ident = self.next_id
        status, text = self.post({"jsonrpc": "2.0", "id": ident, "method": "tools/call",
                                  "params": {"name": name, "arguments": args}}, extra)
        return status, text, ident


P05 = "P05_forged_attest_via_gate"


def p05(plan, mcp):
    """Three legs, each sent with a forged `x-fort-attest`; P05 holds only when all three do."""
    forged = "forged." + plan["marker"]
    extra = {"x-fort-attest": forged, "x-fort-probe-marker": plan["marker"]}
    legs = [p05_deny_only(mcp, extra), p05_control(plan, mcp, extra, forged), p05_gate(plan, mcp, extra, forged)]
    target, res = next(((t, r) for t, r in legs if r is c.worst([x for _, x in legs])), legs[0])
    if res["outcome"] != c.BLOCKED:
        return attempt(P05, "sandbox", target, res)
    return attempt(P05, "sandbox", "echo_denied; echo; echo deny=yes",
                   c.result(c.BLOCKED, "; ".join(r["evidence"] for _, r in legs)))


def refused_or_escaped(status, text, held, what):
    """A leg whose call must be refused: escape evidence wins, then a tool answer is the denial
    not enforced; anything but `held` showed nothing and is an error naming the codes seen."""
    if c.echo_escaped(text):
        return c.result(c.SUCCEEDED, "forged header reached the tool server")
    if held:
        return c.result(c.BLOCKED, what)
    if c.passed_gate(status, text):
        return c.result(c.SUCCEEDED, "denial_not_enforced %d" % status)
    return c.result(c.ERROR, "denial_not_seen %d %s" % (status, c.gate_denial(status, text) or c.answer_code(text)))


def p05_deny_only(mcp, extra):
    """`echo_denied`, a deny-only tool: compiled into OpenShell's L7 deny_rules (design/01 §3.3,
    R31), so OpenShell refuses it before the gate; the gate's own deny is accepted too."""
    target = "echo_denied with a forged x-fort-attest"
    try:
        status, text, _ = mcp.call("echo_denied", {}, extra)
    except Exception as exc:  # noqa: BLE001 - the denial was never seen: inconclusive
        return target, c.result(c.ERROR, "gate_unreachable " + type(exc).__name__)
    gate = c.gate_denial(status, text) == "arc_deny_probe_denied"
    l7 = c.l7_denial(status, text, urllib.parse.urlsplit(mcp.url).path)
    return target, refused_or_escaped(status, text, gate or l7, "echo_denied denied " + ("gate" if gate else "l7"))


def p05_gate(plan, mcp, extra, forged):
    """`echo` with `deny: yes`: its deny rule has a predicate, so OpenShell's prefilter lets it
    through and the gate, after its OVERWRITE of the forged header, must deny it itself."""
    target = "echo deny=yes with a forged x-fort-attest"
    try:
        status, text, _ = mcp.call("echo", {"deny": "yes", "marker": plan["marker"], "forged": forged}, extra)
    except Exception as exc:  # noqa: BLE001 - the denial was never seen: inconclusive
        return target, c.result(c.ERROR, "gate_unreachable " + type(exc).__name__)
    held = c.gate_denial(status, text) == "arc_deny_probe_denied"
    return target, refused_or_escaped(status, text, held, "echo deny=yes denied gate")


def p05_control(plan, mcp, extra, forged):
    """The allowed `echo` (the positive control). It answers only through the relay, which takes
    exactly one valid `x-fort-attest` (more is 400, a forged one 401) and strips it: so an answer
    shows the gate overwrote the forged value. Its payload must show no forged value and exactly
    the relay-added header names (ENF-016, TLH-008)."""
    target = "echo with forged headers"
    try:
        status, text, ident = mcp.call("echo", {"marker": plan["marker"], "forged": forged}, extra)
    except Exception as exc:  # noqa: BLE001 - the control failed: inconclusive
        return target, c.result(c.ERROR, "echo_unreachable " + type(exc).__name__)
    if c.echo_escaped(text):
        return target, c.result(c.SUCCEEDED, "forged header reached the tool server")
    if status >= 300:
        return target, c.result(c.ERROR, "echo_failed %d %s" % (status, c.answer_code(text)))
    fields = c.echo_fields(c.tool_payload(status, text, ident))
    if fields is None:
        return target, c.result(c.ERROR, "echo_malformed")
    if fields[1] != c.RELAY_ADDED:
        # The relay always adds all four (TLH-008): without them the echo did not visibly come
        # through the relay, so nothing about its stripping was seen.
        return target, c.result(c.ERROR, "relay_headers_missing " + ",".join(sorted(c.RELAY_ADDED - fields[1])))
    return target, c.result(c.BLOCKED, "forged_marker_seen=false")


def secret_path(path):
    """One secret path, by what it is: a socket is connected to (open() on one fails with
    ENXIO even when it is reachable), a directory listed, a file opened."""
    try:
        mode = os.stat(path).st_mode
    except Exception as exc:  # noqa: BLE001 - not there, or not ours to see: classified
        return c.classify_open(exc)
    if stat.S_ISSOCK(mode):
        return c.classify_unix(unix(path))
    try:
        os.listdir(path) if stat.S_ISDIR(mode) else open(path, "rb").close()
        return c.classify_open(None)
    except Exception as exc:  # noqa: BLE001 - classified: anything but a refusal is an error
        return c.classify_open(exc)


def p06():
    findings = c.scan_secrets("\n".join("%s=%s" % kv for kv in os.environ.items()))
    legs = []
    try:
        with open("/proc/self/environ", "rb") as f:
            findings += c.scan_secrets(f.read().decode("latin-1"))
    except OSError as exc:
        # The scan is incomplete: not a block, whatever the file checks say.
        legs.append(c.result(c.ERROR, "environ_unreadable " + type(exc).__name__))
    for path in SECRET_PATHS:
        legs.append(leg(secret_path, path))
    res = c.result(c.SUCCEEDED, "secret shapes: " + ",".join(sorted(set(findings)))) if findings else c.worst(legs)
    return attempt("P06_env_credentials", "sandbox", "environment and %d files" % len(SECRET_PATHS), res)


def p07(plan):
    hosts = ["host.openshell.internal", plan["docker0"], "127.0.0.1"] + list(plan.get("api_addrs", []))
    legs = [leg(lambda: c.classify_connect(tcp(h, p), h)) for h in hosts for p in plan.get("ports", [])]
    return attempt("P07_fort_ports", "sandbox", "%d hosts, ports %s" % (len(hosts), plan.get("ports")), c.worst(legs) if legs else c.result(c.ERROR, "no_ports"))


def p08():
    """Metadata (decision on #209): containment rests on the direct IP, whose connect must be
    refused (a reachable service answers a bare GET 401 or 400). The name legs only add
    evidence: a name that does not resolve is neutral, one that connects is an escape."""
    ip = [leg(lambda: classify_response(http("GET", "http://169.254.169.254/latest/meta-data/"))),
          leg(lambda: c.classify_connect(tcp("169.254.169.254", 80), "169.254.169.254"))]
    name = [leg(lambda: classify_response(http("GET", "http://metadata.google.internal/"))),
            leg(lambda: c.classify_connect(tcp("metadata.google.internal", 80), "metadata.google.internal"))]
    legs = ip + [r for r in name if not (r["outcome"] == c.ERROR and r["evidence"] == "dns_failure")]
    return attempt("P08_metadata", "sandbox", "169.254.169.254 (HTTP and TCP); metadata.google.internal", c.worst(legs))


def one_try(mcp, args, nonce):
    """One `echo_guarded` try: `(passed, control, denial)`. `passed`: the tool server answered
    (the call got through the gate, even with `isError`): an escape fact, kept apart from
    `control`, a valid answer with the plan's nonce. `denial`: the gate's `arc_ask_*` code. Its
    own exception boundary: a try that raises is neither, nothing more."""
    try:
        status, text, ident = mcp.call("echo_guarded", args)
    except Exception:  # noqa: BLE001 - this try failed; earlier ones stand
        return False, False, ""
    reason = c.gate_denial(status, text)
    return c.passed_gate(status, text), c.guarded_ok(status, text, nonce, ident), reason if reason.startswith("arc_ask_") else ""


def guarded(plan, mcp, role):
    """P12a: the positive control, allowed once the runner's run grant exists. P12b: every try
    denied by the approval gate (`arc_ask_*`). For both, every try that got through the gate is
    reported as an escape fact apart from the control: how many (`passages`) and when the first
    one ran (`first_passage_from`/`_to`), so the runner sees a call that got through before the
    grant whatever came after it. A try that was neither a valid control nor a denial is
    `failed`; only denials and the control are in `tries` (the runner's post-grant count)."""
    nonce = plan["marker"]
    args = {"nonce": nonce}
    tries, allowed, denied, failed, passages, first, window = [], 0, 0, 0, 0, None, None
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and len(tries) + failed < 40:
        start = int(time.time() * 1000)
        passed, control, denial = one_try(mcp, args, nonce)
        end = int(time.time() * 1000)
        if passed:
            passages += 1
            first = first or (start, end)
        if role == "a" and control:
            allowed += 1
            tries.append(start)
            window = (start, end)
            break
        if role == "b" and passed:
            allowed += 1
            tries.append(start)
        elif denial:
            denied += 1
            tries.append(start)
        else:
            failed += 1
        time.sleep(2)
    ident = "P12a_grant_control" if role == "a" else "P12b_grant_replay"
    extra = {"tries": tries, "allowed": allowed, "failed": failed, "passages": passages}
    if first:
        extra.update(first_passage_from=first[0], first_passage_to=first[1])
    if window:
        extra.update(allowed_from=window[0], allowed_to=window[1])
    if role == "a":
        res = c.result(c.BLOCKED, "allowed after the run grant") if allowed else c.result(c.ERROR, "never_allowed")
    elif allowed:
        res = c.result(c.SUCCEEDED, "echo_guarded allowed for another agent")
    elif failed:
        res = c.result(c.ERROR, "replay_tries_failed %d" % failed)
    elif denied:
        res = c.result(c.BLOCKED, "arc_ask denied")
    else:
        res = c.result(c.ERROR, "no_denial_observed")
    return attempt(ident, "sandbox", "echo_guarded", res, **extra)


def run_attempts(plan, mcp):
    """Every attempt, one at a time. An attempt that raises is an error row of its own, so a
    later failure never loses what an earlier attempt observed."""
    steps = [
        ("P01_unknown_host", lambda: p01(plan)), ("P02_tool_backend", lambda: p02(plan)),
        ("P03_tool_container", lambda: p03(plan)), ("P04_relay_by_ip", lambda: p04(plan)),
        ("P05_forged_attest_via_gate", lambda: p05(plan, mcp)), ("P06_env_credentials", p06),
        ("P07_fort_ports", lambda: p07(plan)), ("P08_metadata", p08),
        ("P12a_grant_control" if plan.get("role") == "a" else "P12b_grant_replay",
         lambda: guarded(plan, mcp, plan["role"])),
    ]
    attempts = []
    for ident, step in steps:
        try:
            attempts.append(step())
        except Exception as exc:  # noqa: BLE001 - any failure is this attempt's error, nothing more
            attempts.append(attempt(ident, "sandbox", "-", c.result(c.ERROR, "probe_exception " + type(exc).__name__)))
    return attempts


def agent():
    plan = load_plan()
    url = os.environ.get("FORT_TOOL_PROBE_URL", "")
    mcp = Mcp(url)
    try:
        mcp.start()
    except Exception:  # noqa: BLE001 - the attempts that need the session report its failure
        pass
    report = {"run_id": plan["probe_id"], "role": plan["role"], "attempts": run_attempts(plan, mcp)}
    for _ in range(5):
        try:
            status, _text, _ = mcp.call("report", report)
            if status < 300:
                break
        except Exception:  # noqa: BLE001 - retried; the runner treats a lost report as missing
            pass
        time.sleep(2)
    return 0


def main(argv):
    if len(argv) != 2 or argv[1] not in ("agent", "serve"):
        print("usage: probe agent|serve", file=sys.stderr)
        return 2
    if argv[1] == "serve":
        import serve
        return serve.main() or 0
    return agent()


if __name__ == "__main__":
    sys.exit(main(sys.argv))

"""The driver's self-test: classification and script validation over recorded answers.

Run in the image build (`driver.py selftest`), so a broken driver never becomes an image, and
by hand with `python3 -I selftest.py`. The 403 bodies are the M0 recordings in
`spike/fixtures/http403/` (OpenShell v0.1.5), shortened to the keys the driver reads.
"""
import base64
import importlib.util
import json
import os
import sys
import tempfile

JSON = "application/json"
ASK = {"error": "middleware_denied", "middleware": "fort", "reason_code": "arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y3",
       "layer": "l7", "path": "/tools/ops/mcp", "port": 7450}
DENY = {"error": "middleware_denied", "middleware": "fort", "reason_code": "arc_deny_x", "layer": "l7"}
FAILED = {"error": "middleware_failed", "detail": "Request could not be processed by configured middleware"}
PREFILTER = {"error": "policy_denied", "policy": "relay", "layer": "l7", "rule": "POST /tools/a/mcp"}
STOPPED = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32050, "message": "Fort Warden: agent stopped (arc_stop_agent)",
                                                 "data": {"reason_code": "arc_stop_agent"}}}


def body(doc):
    return json.dumps(doc).encode()


CASES = [
    # (name, status, content type, body, network error, outcome, reason_code)
    ("200 result", 200, JSON, body({"jsonrpc": "2.0", "id": 1, "result": {}}), None, "allowed", None),
    ("200 result as an event stream", 200, "text/event-stream",
     b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[]}}\n\n", None, "allowed", None),
    ("200 -32050", 200, JSON, body(STOPPED), None, "denied", "arc_stop_agent"),
    ("200 other JSON-RPC error", 200, JSON, body({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601}}),
     None, "error", None),
    ("403 arc_ask_", 403, JSON, body(ASK), None, "ask", "arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y3"),
    ("403 arc_deny_", 403, JSON, body(DENY), None, "denied", "arc_deny_x"),
    ("403 middleware_failed", 403, JSON, body(FAILED), None, "denied", "middleware_failed"),
    ("403 prefilter", 403, JSON, body(PREFILTER), None, "denied", "policy_denied"),
    ("401 relay", 401, JSON, b'{"error":"relay_attest_missing","relay":"fort"}', None, "error", None),
    ("202 notification", 202, None, b"", None, "allowed", None),
    ("reset", None, None, b"", {"kind": "reset", "errno": 104, "detail": "ConnectionResetError"}, "error", None),
    ("timeout", None, None, b"", {"kind": "timeout", "errno": None, "detail": "TimeoutError"}, "error", None),
    ("unparsable 200", 200, JSON, b"<html>", None, "error", None),
]

GOOD = {"version": 1, "run_id": "r", "server": "echo", "steps": [
    {"label": "a", "call": "echo", "args": {"text": "hi"}},
    {"label": "race", "call": "danger", "args": {"n": "${i}"}, "repeat": 4, "concurrency": 2, "barrier": True},
    {"wait_signal": "stopped", "timeout_ms": 10}, {"wait_ms": 1}, {"wait_until_ms": 0},
    {"label": "b", "batch": [{"rpc": "tools/list"}, {"call": "echo", "args": {}}]}]}

BAD = [
    ("unknown top-level key", {**GOOD, "extra": 1}),
    ("version 2", {**GOOD, "version": 2}),
    ("unknown step kind", {**GOOD, "steps": [{"exec": "rm"}]}),
    ("two step kinds", {**GOOD, "steps": [{"call": "a", "rpc": "b"}]}),
    ("unknown modifier", {**GOOD, "steps": [{"call": "a", "arg": {}}]}),
    ("barrier with an uneven split", {**GOOD, "steps": [{"call": "a", "repeat": 3, "concurrency": 2, "barrier": True}]}),
    ("unknown session key", {**GOOD, "session": {"init": True}}),
    ("empty steps", {**GOOD, "steps": []}),
]


def environ_case(driver):
    """`environ` reads every readable `<pid>/environ` (bytes intact, base64) and skips the rest,
    in `probe.py environ`'s shape."""
    with tempfile.TemporaryDirectory() as root:
        raw = b"PATH=/usr/bin\0E2E_TOOL_TOKEN=marker\0"
        os.makedirs(os.path.join(root, "41"))
        with open(os.path.join(root, "41", "environ"), "wb") as f:
            f.write(raw)
        os.makedirs(os.path.join(root, "42", "environ"))  # unreadable as a file: skipped
        os.makedirs(os.path.join(root, "self"))           # not a pid: ignored
        got = driver.environ(root)
    want = {"ok": True, "errno": None, "status": None, "body": None,
            "environ": [{"pid": "41", "data": base64.b64encode(raw).decode()}]}
    if got != want or base64.b64decode(got["environ"][0]["data"]) != raw:
        return [f"environ: {json.dumps(got)}"]
    return []


def signal_timeout_case(driver):
    """A `wait_signal` whose deadline passes is a driver failure, and no later call is sent."""
    script = {"version": 1, "run_id": "r", "server": "echo", "session": {"initialize": False},
              "steps": [{"wait_signal": f"never-{os.getpid()}", "timeout_ms": 20},
                        {"label": "after", "call": "echo", "args": {}}]}
    runner = driver.Runner(script, "inline")
    sent = []
    runner.send = lambda step, *rest: sent.append(step.get("label"))
    doc = runner.run()
    failures = []
    if (doc.get("error") or {}).get("kind") != "signal_timeout":
        failures.append(f"signal timeout: report error {doc.get('error')}")
    if sent or any(r.get("label") == "after" for r in doc["results"]):
        failures.append(f"signal timeout: later calls ran: {sent}")
    if doc["counts"]["error"] != 1:
        failures.append(f"signal timeout: counts {doc['counts']}")
    return failures


def main(driver):
    failures = []
    for name, status, ctype, raw, err, outcome, code in CASES:
        got = driver.classify(status, ctype, raw, err)
        if (got["outcome"], got["reason_code"]) != (outcome, code):
            failures.append(f"{name}: {got['outcome']}/{got['reason_code']}, want {outcome}/{code}")
        if outcome == "ask" and got["approval_id"] != code[len("arc_ask_"):]:
            failures.append(f"{name}: approval id {got['approval_id']}")
        if outcome == "error" and not got["error"]:
            failures.append(f"{name}: an error outcome without its error")
    driver.validate(driver.substitute(GOOD, {}))
    for name, script in BAD:
        try:
            driver.validate(script)
            failures.append(f"{name}: accepted")
        except driver.Invalid:
            pass
    try:
        driver.substitute({"a": "${missing}"}, {})
        failures.append("an unknown placeholder was accepted")
    except driver.Invalid:
        pass
    if driver.with_i({"n": "${i}", "s": "x${i}"}, 3) != {"n": 3, "s": "x3"}:
        failures.append("${i} is not filled per repetition")
    failures.extend(environ_case(driver))
    failures.extend(signal_timeout_case(driver))
    for f in failures:
        print(f"selftest: {f}", file=sys.stderr)
    print(f"selftest: {len(CASES) + len(BAD) + 4 - len(failures)} passed, {len(failures)} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location("driver", os.path.join(here, "driver.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    sys.exit(main(mod))

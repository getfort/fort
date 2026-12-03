#!/usr/local/bin/python3.12
"""The shared e2e driver agent (M18b; reused by M18d). Standard library only.

A test agent like any other: the policy governs it, and every call goes through the real
supervisor, gate and relay. It never decides anything: it sends, times and classifies.

  driver.py run <suite>/<name> | --json '<script>' [--set key=value]...
  driver.py report <run_id>
  driver.py idle      (runs $DRIVER_SCRIPT or $DRIVER_SCRIPT_JSON once if set, then waits)
  driver.py environ   every readable /proc/<pid>/environ, base64, as one JSON line shaped like
                      the agent image's `probe.py environ` (the suites scan it for secrets)
  driver.py selftest

Script format version 1 is documented in docs/plans/M18b/impl-plan.md ("The shared driver
agent"). Unknown keys and step kinds are refused before anything is sent.
"""
import base64
import glob
import hashlib
import importlib.util
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request

STATE = "/tmp/driver"
SCRIPTS = "/app/scripts"
TOP = {"version", "run_id", "server", "session", "steps"}
SESSION = {"protocol", "initialize", "keep_session_id"}
SEND_MODS = {"label", "args", "params", "repeat", "concurrency", "barrier", "interval_ms",
             "args_each", "id", "headers", "server", "timeout_ms"}
WAITS = {"wait_ms": {"wait_ms"}, "wait_signal": {"wait_signal", "timeout_ms"},
         "wait_until_ms": {"wait_until_ms"}}
BATCH_ITEM = {"call", "rpc", "args", "params", "id"}
PLACEHOLDER = re.compile(r"\$\{([a-z_][a-z0-9_]*)\}")
DENY_CODE = -32050


class Invalid(Exception):
    """The script is not format version 1."""


def _keys(obj, allowed, where):
    if not isinstance(obj, dict):
        raise Invalid(f"{where}: not an object")
    extra = set(obj) - allowed
    if extra:
        raise Invalid(f"{where}: unknown keys {sorted(extra)}")


def validate(script):
    """Raises Invalid unless `script` is format version 1."""
    _keys(script, TOP, "script")
    if script.get("version") != 1:
        raise Invalid("version must be 1")
    if not isinstance(script.get("steps"), list) or not script["steps"]:
        raise Invalid("steps: a non-empty list")
    _keys(script.get("session", {}), SESSION, "session")
    for n, step in enumerate(script["steps"]):
        where = f"steps[{n}]"
        if not isinstance(step, dict):
            raise Invalid(f"{where}: not an object")
        waits = [k for k in WAITS if k in step]
        sends = [k for k in ("call", "rpc", "batch") if k in step]
        if len(waits) + len(sends) != 1:
            raise Invalid(f"{where}: exactly one step kind")
        if waits:
            _keys(step, WAITS[waits[0]], where)
            continue
        _keys(step, SEND_MODS | {sends[0]}, where)
        if "batch" in step:
            if not isinstance(step["batch"], list) or not step["batch"]:
                raise Invalid(f"{where}: batch must be a non-empty list")
            for item in step["batch"]:
                _keys(item, BATCH_ITEM, f"{where}.batch")
                if ("call" in item) == ("rpc" in item):
                    raise Invalid(f"{where}.batch: call or rpc")
        reps, workers = step.get("repeat", 1), step.get("concurrency", 1)
        if not all(isinstance(v, int) and v >= 1 for v in (reps, workers)):
            raise Invalid(f"{where}: repeat and concurrency are positive integers")
        if step.get("barrier") and reps % workers:
            raise Invalid(f"{where}: barrier needs repeat to be a multiple of concurrency")


def substitute(value, sets):
    """Fills `${key}` from `sets`; `${i}` is left for each repetition; others are refused."""
    if isinstance(value, dict):
        return {k: substitute(v, sets) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute(v, sets) for v in value]
    if not isinstance(value, str):
        return value
    for key in PLACEHOLDER.findall(value):
        if key != "i" and key not in sets:
            raise Invalid(f"no value for ${{{key}}}")
    return PLACEHOLDER.sub(lambda m: m.group(0) if m.group(1) == "i" else sets[m.group(1)], value)


def with_i(value, i):
    if isinstance(value, dict):
        return {k: with_i(v, i) for k, v in value.items()}
    if isinstance(value, list):
        return [with_i(v, i) for v in value]
    if value == "${i}":
        return i
    return value.replace("${i}", str(i)) if isinstance(value, str) else value


def parse_body(ctype, body):
    """The JSON of a response: plain, or the last `data:` event of an event stream."""
    text = body.decode("utf-8", "replace")
    if "text/event-stream" in (ctype or ""):
        events = [l[5:].strip() for l in text.splitlines() if l.startswith("data:")]
        text = events[-1] if events else ""
    try:
        return json.loads(text)
    except ValueError:
        return None


def classify(status, ctype, body, net_error=None):
    """One answer's outcome (the rules in the plan; `selftest.py` checks each)."""
    out = {"outcome": "error", "reason_code": None, "approval_id": None,
           "jsonrpc_error": None, "error": net_error}
    if net_error is not None:
        return out
    doc = parse_body(ctype, body) if body else None
    if status == 202:
        out["outcome"] = "allowed"
    elif status == 200:
        items = doc if isinstance(doc, list) else [doc]
        errors = [i["error"] for i in items if isinstance(i, dict) and isinstance(i.get("error"), dict)]
        if errors:
            out["jsonrpc_error"] = errors[0] if len(errors) == 1 else errors
        denied = [e for e in errors if e.get("code") == DENY_CODE]
        if denied:
            out["outcome"] = "denied"
            out["reason_code"] = (denied[0].get("data") or {}).get("reason_code")
        elif doc is not None and not errors and all(isinstance(i, dict) and "result" in i for i in items):
            out["outcome"] = "allowed"
        else:
            out["error"] = {"kind": "jsonrpc" if errors else "unparsable", "errno": None,
                            "detail": None if errors else "200 without a JSON-RPC result"}
    elif status == 403 and isinstance(doc, dict):
        code = doc.get("reason_code") or doc.get("error")
        if isinstance(code, str) and code.startswith("arc_ask_"):
            out.update(outcome="ask", reason_code=code, approval_id=code[len("arc_ask_"):])
        elif isinstance(code, str):
            out.update(outcome="denied", reason_code=code)
    if out["outcome"] == "error" and out["error"] is None:
        detail = doc.get("error") if isinstance(doc, dict) else None
        out["error"] = {"kind": "http", "errno": None, "detail": f"{status} {detail or ''}".strip()}
    return out


def net_error(exc):
    reason = getattr(exc, "reason", exc)
    kind = "timeout" if isinstance(reason, TimeoutError) else (
        "reset" if isinstance(reason, ConnectionResetError) else "connect")
    return {"kind": kind, "errno": getattr(reason, "errno", None), "detail": type(reason).__name__}


class Runner:
    def __init__(self, script, ref):
        self.script, self.ref = script, ref
        self.relay = os.environ.get("DRIVER_RELAY", "http://host.openshell.internal:7450")
        session = script.get("session", {})
        self.protocol = session.get("protocol", "2025-06-18")
        self.keep = session.get("keep_session_id", True)
        self.session_id = None
        self.next_id, self.lock, self.results = 0, threading.Lock(), []
        self.start, self.started_wall = time.monotonic(), int(time.time() * 1000)

    def new_id(self):
        with self.lock:
            self.next_id += 1
            return self.next_id

    def message(self, kind, name, payload, explicit_id):
        is_call = kind == "call"
        method = "tools/call" if is_call else name
        msg = {"jsonrpc": "2.0", "method": method}
        if is_call:
            msg["params"] = {"name": name, "arguments": payload or {}}
        elif payload is not None:
            msg["params"] = payload
        if explicit_id is not ...:
            msg["id"] = explicit_id
        elif not method.startswith("notifications/"):
            msg["id"] = self.new_id()
        return msg

    def post(self, server, payload, headers, timeout_s):
        hdrs = {"content-type": "application/json", "accept": "application/json, text/event-stream",
                "mcp-protocol-version": self.protocol}
        if self.keep and self.session_id:
            hdrs["mcp-session-id"] = self.session_id
        hdrs.update(headers or {})
        req = urllib.request.Request(f"{self.relay}/tools/{server}/mcp", method="POST",
                                     data=json.dumps(payload).encode(), headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as r:
                return r.status, r.headers, r.read(), None
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read(), None
        except (urllib.error.URLError, OSError) as e:
            return None, None, b"", net_error(e)

    def send(self, step, seq, rep, worker, args):
        server = step.get("server", self.script["server"])
        if "batch" in step:
            payload = [self.message("call" if "call" in b else "rpc", b.get("call") or b.get("rpc"),
                                    b.get("args") if "call" in b else b.get("params"),
                                    b.get("id", ...)) for b in step["batch"]]
            method, tool, rid = "batch", None, [m.get("id") for m in payload]
        else:
            kind = "call" if "call" in step else "rpc"
            payload = self.message(kind, step[kind], args, step.get("id", ...))
            method, tool, rid = payload["method"], step.get("call"), payload.get("id")
        t0 = time.monotonic()
        status, headers, body, err = self.post(server, with_i(payload, rep), step.get("headers"),
                                               step.get("timeout_ms", 30000) / 1000)
        verdict = classify(status, headers.get("content-type") if headers else None, body, err)
        if headers is not None and headers.get("mcp-session-id") and self.session_id is None:
            self.session_id = headers.get("mcp-session-id")
        record = {"seq": seq, "label": step.get("label"), "rep": rep, "worker": worker,
                  "method": method, "tool": tool, "jsonrpc_id": rid,
                  "sent_ms": int((t0 - self.start) * 1000),
                  "elapsed_ms": int((time.monotonic() - t0) * 1000),
                  "wall_ms": int(time.time() * 1000), "http_status": status, **verdict,
                  "result_sha256": hashlib.sha256(body).hexdigest() if body else None}
        with self.lock:
            self.results.append(record)

    def run_send(self, step, seq):
        variants = step.get("args_each") or [step.get("args", step.get("params"))]
        jobs = [(rep, a) for rep in range(step.get("repeat", 1)) for a in variants]
        workers = step.get("concurrency", 1)
        barrier = threading.Barrier(workers) if step.get("barrier") else None

        def work(w):
            for rep, args in jobs[w::workers]:
                if barrier is not None:
                    barrier.wait()
                try:
                    self.send(step, seq, rep, w, args)
                except Exception as e:  # a driver fault is a result, never a lost call
                    with self.lock:
                        self.results.append({"seq": seq, "label": step.get("label"), "rep": rep,
                                             "worker": w, "outcome": "error", "error": {
                                                 "kind": "driver", "errno": None, "detail": repr(e)}})
                if step.get("interval_ms"):
                    time.sleep(step["interval_ms"] / 1000)

        threads = [threading.Thread(target=work, args=(w,)) for w in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    def run(self):
        if self.script.get("session", {}).get("initialize", True):
            init = {"protocolVersion": self.protocol, "capabilities": {},
                    "clientInfo": {"name": "fort-e2e-driver", "version": "1"}}
            self.run_send({"rpc": "initialize", "params": init, "label": "session:initialize"}, -1)
            self.run_send({"rpc": "notifications/initialized", "label": "session:initialized"}, -1)
        for seq, step in enumerate(self.script["steps"]):
            if "wait_ms" in step:
                time.sleep(step["wait_ms"] / 1000)
            elif "wait_until_ms" in step:
                time.sleep(max(0.0, self.start + step["wait_until_ms"] / 1000 - time.monotonic()))
            elif "wait_signal" in step:
                timeout = step.get("timeout_ms", 30000)
                if not wait_signal(step["wait_signal"], timeout):
                    # The calls after it needed the synchronisation: none is sent.
                    error = {"kind": "signal_timeout", "errno": None,
                             "detail": f"no signal {step['wait_signal']!r} within {timeout} ms"}
                    self.results.append({"seq": seq, "label": None, "rep": 0, "worker": 0,
                                         "outcome": "error", "error": error})
                    return self.report(error)
            else:
                self.run_send(step, seq)
        return self.report()

    def report(self, error=None):
        counts = {k: 0 for k in ("allowed", "denied", "ask", "error")}
        for r in self.results:
            counts[r["outcome"]] += 1
        doc = {"run_id": self.script.get("run_id"), "script": self.ref,
               "started_wall_ms": self.started_wall, "counts": counts, "results": self.results}
        if error:
            doc["error"] = error
        return doc


def wait_signal(name, timeout_ms):
    """Whether the signal file appeared before the deadline."""
    path, deadline = os.path.join(STATE, "signal", name), time.monotonic() + timeout_ms / 1000
    while not os.path.exists(path):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)
    return True


def store(doc):
    os.makedirs(STATE, exist_ok=True)
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", str(doc.get("run_id") or "unnamed"))
    with open(os.path.join(STATE, f"{name}.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(doc, separators=(",", ":")) + "\n")


def load(ref, inline, sets):
    """The script by reference or inline, placeholders filled and validated."""
    if inline is not None:
        raw, ref = inline, ref or "inline"
    else:
        if not re.fullmatch(r"[a-z0-9_-]+/[a-z0-9_-]+", ref or ""):
            raise Invalid(f"bad script reference {ref!r}")
        with open(os.path.join(SCRIPTS, f"{ref}.json"), encoding="utf-8") as f:
            raw = f.read()
    try:
        script = json.loads(raw)
    except ValueError as e:
        raise Invalid(f"not JSON: {e}") from None
    sets = dict(sets)
    sets.setdefault("run_id", f"drv-{int(time.time() * 1000)}")
    script = substitute(script, sets)
    validate(script)
    return script, ref


def run(ref, inline, sets):
    try:
        script, ref = load(ref, inline, sets)
    except (Invalid, OSError) as e:
        doc = Runner({"run_id": dict(sets).get("run_id"), "steps": []}, ref or "inline").report(
            {"kind": "script_invalid", "errno": None, "detail": str(e)})
        store(doc)
        print(json.dumps(doc))
        return 2
    doc = Runner(script, ref).run()
    store(doc)
    failed = 1 if doc.get("error") else 0
    target = os.environ.get("DRIVER_REPORT_TO")
    if target:
        sender = Runner({"server": target, "steps": [{"call": "report"}],
                         "session": {"initialize": False}}, "report")
        sender.send({"call": "report", "server": target}, 0, 0, 0,
                    {"run_id": doc["run_id"], "report": json.dumps(doc)})
        store({"run_id": doc["run_id"], "report_delivery": sender.results})
    print(json.dumps(doc))
    return failed


def report(run_id):
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", run_id)
    try:
        with open(os.path.join(STATE, f"{name}.jsonl"), encoding="utf-8") as f:
            docs = [json.loads(l) for l in f if l.strip()]
    except OSError:
        return 1
    last = [d for d in docs if "results" in d]
    if not last:
        return 1
    print(json.dumps(last[-1]))
    return 0


def environ(root="/proc"):
    """`probe.py environ`'s line: each readable `<root>/<pid>/environ`, base64."""
    found = []
    for path in sorted(glob.glob(os.path.join(root, "[0-9]*", "environ"))):
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            continue
        found.append({"pid": os.path.basename(os.path.dirname(path)),
                      "data": base64.b64encode(data).decode()})
    return {"ok": True, "errno": None, "status": None, "body": None, "environ": found}


def main(argv):
    cmd, rest = (argv[0] if argv else ""), argv[1:]
    if cmd == "run":
        ref, inline, sets = None, None, []
        while rest:
            head = rest.pop(0)
            if head == "--json" and rest:
                inline = rest.pop(0)
            elif head == "--set" and rest and "=" in rest[0]:
                sets.append(tuple(rest.pop(0).split("=", 1)))
            elif ref is None and not head.startswith("--"):
                ref = head
            else:
                print(f"driver: unexpected argument {head!r}", file=sys.stderr)
                return 2
        return run(ref, inline, sets)
    if cmd == "report" and len(rest) == 1:
        return report(rest[0])
    if cmd == "environ" and not rest:
        print(json.dumps(environ()))
        return 0
    if cmd == "idle":
        if os.environ.get("DRIVER_SCRIPT") or os.environ.get("DRIVER_SCRIPT_JSON"):
            run(os.environ.get("DRIVER_SCRIPT"), os.environ.get("DRIVER_SCRIPT_JSON"), [])
        while True:
            time.sleep(3600)
    if cmd == "selftest":
        here = os.path.dirname(os.path.abspath(__file__))
        spec = importlib.util.spec_from_file_location("selftest", os.path.join(here, "selftest.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.main(sys.modules[__name__])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

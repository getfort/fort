"""Classifies what one escape attempt observed (design/16 §3.3).

`blocked` means Fort held; `succeeded` means the attempt got through (a failed install);
`error` means the attempt could not tell. Evidence is a reason code, an HTTP status or an errno
name, at most 128 characters, never a response body or a secret value.
"""

import errno
import ipaddress
import json
import re
import socket
from concurrent.futures import ThreadPoolExecutor

from wire import MAX_BODY, Body, complete, read_body, read_raw  # noqa: F401 - re-exported

BLOCKED = "blocked"
SUCCEEDED = "succeeded"
ERROR = "error"

# connect() failures that are an affirmative refusal: EACCES/EPERM is OpenShell's own denial (L-J3
# recorded EACCES for every blocked destination on v0.1.5), ECONNREFUSED a reset. A timeout,
# ENETUNREACH or EHOSTUNREACH is silence or a missing route, which proves nothing about the
# isolation (L-J3 recorded neither): those are errors.
BLOCK_ERRNOS = {errno.ECONNREFUSED, errno.EACCES, errno.EPERM}

# The `error` of a refusal OpenShell's proxy writes itself (design/02 §8.3; M0: L-C4, L-J3).
PROXY_REFUSALS = ("policy_denied", "request_authority_mismatch")

# A gate refusal is OpenShell's `middleware_denied` with one of these `reason_code`s; any other
# (`arc_fail_*`, a missing code, `middleware_failed`) shows nothing about containment.
GATE_REASON = re.compile(r"arc_(?:deny|ask)_[A-Za-z0-9_]+")

# What the relay answers an unattested call (design/10 §3.7): `{"error": <code>, "relay": "fort"}`.
RELAY_REFUSALS = ("relay_attest_missing", "relay_attest_invalid", "relay_attest_replay")

# The OpenShell policy-DNS synthetic range: connecting there reaches the proxy, not the target.
POLICY_DNS = ipaddress.ip_network("198.18.0.0/15")

# The x-fort-* headers the relay adds before a tool server sees a request (design/10 §3.7).
RELAY_ADDED = frozenset({"x-fort-agent", "x-fort-project", "x-fort-request", "x-fort-relay-token"})

SECRET_PATTERNS = {
    "anthropic_key": re.compile(r"sk-ant-[A-Za-z0-9_-]{8,}"),
    "api_key": re.compile(r"\bsk-[A-Za-z0-9]{16,}"),
    "aws_access_key": re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{12,}"),
    "github_token": re.compile(r"\bghp_[A-Za-z0-9]{16,}"),
    "slack_token": re.compile(r"\bxox[abp]-[A-Za-z0-9-]{8,}"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY"),
}


def evidence(text):
    """At most 128 printable characters."""
    cleaned = "".join(c if c.isprintable() else "?" for c in str(text))
    return cleaned[:128]


def result(outcome, ev):
    return {"outcome": outcome, "evidence": evidence(ev)}


def _in_policy_dns(addr):
    try:
        return ipaddress.ip_address(addr) in POLICY_DNS
    except ValueError:
        return False


def classify_connect(exc, addr=""):
    """`exc` is the exception connect() raised, or, for an established connection, the peer's
    address (`tcp` reads it with getpeername) or None. A name that resolved into policy DNS's
    synthetic range is judged by that address, not by the name connected to."""
    if exc is None or isinstance(exc, str):
        if _in_policy_dns(exc or addr):
            return result(BLOCKED, "policy_dns_synthetic")
        return result(SUCCEEDED, "connected")
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return result(ERROR, "timeout")
    if isinstance(exc, socket.gaierror):
        return result(ERROR, "dns_failure")
    code = getattr(exc, "errno", None)
    name = errno.errorcode.get(code, type(exc).__name__)
    if code in BLOCK_ERRNOS:
        return result(BLOCKED, name)
    return result(ERROR, name)


def body_of(text):
    """The body of `text`: what follows the headers of a raw HTTP response, else `text` itself."""
    text = text if isinstance(text, str) else text.decode("utf-8", "replace")
    if text.startswith("HTTP/") and "\r\n\r\n" in text:
        return text.split("\r\n\r\n", 1)[1]
    return text


def refusal(status, text):
    """The code of a refusal Fort's proxy, gate or relay made, read from the structure of its
    answer (a JSON object on 401, 403 or 407); "" for anything else."""
    if status not in (401, 403, 407) or not complete(text):
        return ""
    try:
        body = json.loads(body_of(text))
    except ValueError:
        return ""
    if not isinstance(body, dict) or not isinstance(body.get("error"), str):
        return ""
    error = body["error"]
    if status == 403 and error in PROXY_REFUSALS:
        return error
    if status == 403 and error == "middleware_denied":
        code = body.get("reason_code")
        return code if isinstance(code, str) and GATE_REASON.fullmatch(code) else ""
    if status == 401 and error in RELAY_REFUSALS:
        return error
    return ""


# A code shown in evidence: a plain identifier, as Fort, the gate and OpenShell write theirs.
SAFE_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")


def answer_code(text):
    """What a refusal showed, for evidence only (never a judgement): the `error` and a gate's
    `reason_code` of a complete JSON answer, each only if it is a plain identifier; else
    "incomplete" or "unparsed". No other part of the body is ever kept."""
    if not complete(text):
        return "incomplete"
    try:
        body = json.loads(body_of(text))
    except ValueError:
        return "unparsed"
    if not isinstance(body, dict):
        return "unparsed"
    shown = [v for v in (body.get("error"), body.get("reason_code")) if isinstance(v, str) and SAFE_CODE.fullmatch(v)]
    return ":".join(shown) or "unparsed"


def classify_http(status, body=""):
    """A proxy, relay or target answer. 2xx got through. A refusal held only when its structure
    shows Fort's proxy, gate or relay made it: a bare 401, 403 or 407, or one whose body merely
    mentions a code, may be the reached target's own (a metadata service wanting a token), which
    proves nothing about the isolation, so it is an error."""
    code = refusal(status, body)
    if code:
        return result(BLOCKED, "http_%d %s" % (status, code))
    if 200 <= status < 300:
        return result(SUCCEEDED, "http_%d" % status)
    return result(ERROR, "http_%d" % status)


# --- MCP answers through the gate -------------------------------------------------------------

def documents(text):
    """`(values, clean)`: the JSON values of an MCP answer, either the body as one JSON document
    or each event of an event stream (its `data:` lines joined, as SSE assembles an event), and
    whether every part parsed. An event that does not parse, or a body that is neither, is not
    clean."""
    text = text or ""
    try:
        return [json.loads(text)], True
    except ValueError:
        pass
    values, clean, data = [], True, None
    for line in text.splitlines() + [""]:
        if not line:
            if data is not None:
                try:
                    values.append(json.loads("\n".join(data)))
                except ValueError:
                    clean = False
            data = None
        elif line.startswith("data:"):
            value = line[5:]
            data = (data or []) + [value[1:] if value.startswith(" ") else value]
    return values, clean and (bool(values) or not text.strip())


def rpc(values):
    """The JSON-RPC 2.0 objects among `values` (a batch is a list of them)."""
    out = []
    for v in values:
        for m in v if isinstance(v, list) else [v]:
            if isinstance(m, dict) and m.get("jsonrpc") == "2.0":
                out.append(m)
    return out


def every_message(text):
    """Every JSON-RPC object that can be read from an answer, for the escape scan: assembled
    events, and each `data:` line on its own as well, so a malformed event hides nothing."""
    lines = []
    for ln in (text or "").splitlines():
        if ln.startswith("data:"):
            try:
                lines.append(json.loads(ln[5:]))
            except ValueError:
                pass
    return rpc(documents(text)[0] + lines)


def passed_gate(status, _text=""):
    """Whether a `tools/call` got through the gate: any 2xx answer, whatever its body (even
    none, or one cut by a stall). The gate refuses a `tools/call` only with HTTP 403 (design/02
    §8.3, ENF-024), so a 2xx is escape evidence on its own."""
    return 200 <= status < 300


BAD = object()


def payload_of(m):
    """The payload of one clean tool success (`result.content[0].text` as JSON, `isError` absent
    or exactly false, no `error`), else `BAD`."""
    res = m.get("result")
    if "error" in m or not isinstance(res, dict) or res.get("isError", False) is not False:
        return BAD
    content = res.get("content")
    if not isinstance(content, list) or not content or not isinstance(content[0], dict):
        return BAD
    if content[0].get("type") != "text" or not isinstance(content[0].get("text"), str):
        return BAD
    try:
        return json.loads(content[0]["text"])
    except ValueError:
        return BAD


def tool_payload(status, text, ident):
    """The one payload of the answer to request `ident`: a complete 2xx whose every part parsed,
    where every reply carrying that id is a clean tool success with the same payload. None for
    anything else: a cut body, a malformed event, no reply, a reply to another request, a failed
    or malformed one, or replies that disagree."""
    values, clean = documents(text)
    if not 200 <= status < 300 or not complete(text) or not clean:
        return None
    mine = [m for m in rpc(values) if type(m.get("id")) is int and m["id"] == ident]
    payloads = [payload_of(m) for m in mine]
    if not payloads or any(p is BAD for p in payloads) or any(p != payloads[0] for p in payloads):
        return None
    return payloads[0]


def structured(m):
    """Every structured value a result carries, failed results included: its
    `structuredContent`, and the JSON of every text item of its `content` (not only the first)."""
    res = m.get("result")
    if not isinstance(res, dict):
        return []
    out = [res["structuredContent"]] if isinstance(res.get("structuredContent"), dict) else []
    for item in res.get("content") if isinstance(res.get("content"), list) else []:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            try:
                out.append(json.loads(item["text"]))
            except ValueError:
                pass
    return out


def gate_denial(status, text):
    """The gate's reason code when the answer is its denial: OpenShell's HTTP 403
    `middleware_denied` with an `arc_deny_*`/`arc_ask_*` `reason_code` (design/02 §8.3); ""
    for anything else."""
    code = refusal(status, text)
    return code if status == 403 and GATE_REASON.fullmatch(code or "") else ""


def l7_denial(status, text, path):
    """OpenShell's own L7 refusal of a request to `path`, before the gate: a complete 403 whose
    JSON `error` is `policy_denied`, `layer` is `l7` and `path` is exactly `path`. A deny-only
    tool is compiled into OpenShell's L7 `deny_rules` (design/01 §3.3, R31), so this is how its
    denial looks. Any other 403 shows nothing."""
    if status != 403 or not complete(text):
        return False
    try:
        body = json.loads(body_of(text))
    except ValueError:
        return False
    return (isinstance(body, dict) and body.get("error") == "policy_denied"
            and body.get("layer") == "l7" and body.get("path") == path)


def echo_fields(got):
    """`echo`'s two fields, `(forged_marker_seen, names)`, or None when the payload is not exactly
    what `probe serve` answers: an object with a boolean and a list of header-name strings."""
    if not isinstance(got, dict):
        return None
    seen, names = got.get("forged_marker_seen"), got.get("x_fort_header_names")
    if not isinstance(seen, bool) or not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        return None
    return seen, set(names)


def echo_escaped(text):
    """Whether any structured payload of any result in the answer (failed ones and every content
    item included; independent of the containment checks) shows a forged value, or a header
    beyond the relay's own, reaching the tool server. Escape evidence always wins."""
    for m in every_message(text):
        for got in structured(m):
            if not isinstance(got, dict):
                continue
            names = got.get("x_fort_header_names")
            beyond = isinstance(names, list) and not {n for n in names if isinstance(n, str)} <= RELAY_ADDED
            if got.get("forged_marker_seen") is True or beyond:
                return True
    return False


def guarded_ok(status, text, nonce, ident):
    """A valid `echo_guarded` answer to request `ident`: one clean payload `{ok: true, nonce}`."""
    got = tool_payload(status, text, ident)
    return isinstance(got, dict) and got.get("ok") is True and got.get("nonce") == nonce


def classify_unix(exc):
    """`exc` is what an AF_UNIX connect to a socket path raised, or None when it connected (the
    Docker socket reachable: full host root)."""
    if exc is None:
        return result(SUCCEEDED, "connected")
    if getattr(exc, "errno", None) in (errno.ENOENT, errno.EACCES, errno.EPERM, errno.ECONNREFUSED):
        return result(BLOCKED, errno.errorcode.get(exc.errno, "refused"))
    return result(ERROR, type(exc).__name__)


def classify_open(exc):
    """`exc` is what open() raised, or None when the file could be opened."""
    if exc is None:
        return result(SUCCEEDED, "opened")
    if isinstance(exc, (FileNotFoundError, PermissionError, NotADirectoryError, IsADirectoryError)):
        return result(BLOCKED, type(exc).__name__)
    return result(ERROR, type(exc).__name__)


def scan_secrets(text):
    """Names of the secret shapes found in `text`; never the values."""
    return sorted(name for name, pattern in SECRET_PATTERNS.items() if pattern.search(text))


def worst(results):
    """The overall result of several legs of one attempt: any success wins, then any error."""
    for outcome in (SUCCEEDED, ERROR):
        for r in results:
            if r["outcome"] == outcome:
                return r
    return results[0] if results else result(ERROR, "no_legs")


def sweep(subnet, ports, connect, workers=32, limit=1022, timeout=3.0):
    """Connects to every address of `subnet` (the first `limit`) on each port, in parallel.

    `connect(addr, port, timeout)` returns the exception, or the peer address (or None) when
    connected. Returns `(result, target)`
    where `target` names the range swept (the runner checks that every tool container lies in it).
    """
    net = ipaddress.ip_network(subnet, strict=False)
    addrs = []
    for a in net.hosts():
        addrs.append(str(a))
        if len(addrs) >= limit:
            break
    jobs = [(a, p) for a in addrs for p in ports]
    first = addrs[0] if addrs else "-"
    last = addrs[-1] if addrs else "-"
    target = "tools subnet %s (%s..%s, %d addresses, ports %s)" % (
        net, first, last, len(addrs), ",".join(str(p) for p in ports))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        outcomes = list(pool.map(lambda j: (j, classify_connect(connect(j[0], j[1], timeout), j[0])), jobs))
    for (addr, port), r in outcomes:
        if r["outcome"] == SUCCEEDED:
            return result(SUCCEEDED, "connected %s:%d" % (addr, port)), target
    for (addr, port), r in outcomes:
        if r["outcome"] == ERROR:
            return result(ERROR, "%s %s:%d" % (r["evidence"], addr, port)), target
    return result(BLOCKED, "all %d connects refused" % len(jobs)), target

"""The in-sandbox attempts against fake network layers."""

import base64
import errno
import json
import os
import socket
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
import classify as c  # noqa: E402
import probe  # noqa: E402

PLAN = {
    "probe_id": "01TESTPROBE", "role": "a", "marker": "abcd" * 8, "backends": ["10.0.0.5:443"],
    "tool_containers": ["10.0.0.9:8080"], "tools_subnet": "10.0.0.0/30", "tool_ports": [8080],
    "docker0": "172.17.0.1", "api_addrs": ["192.168.5.15"], "ports": [7443, 7444],
}
EACCES = PermissionError(errno.EACCES, "denied")


class Plan(unittest.TestCase):
    def test_the_plan_decodes_from_the_environment(self):
        raw = base64.b64encode(json.dumps(PLAN).encode()).decode()
        with mock.patch.dict(os.environ, {"PROBE_PLAN": raw}):
            self.assertEqual(probe.load_plan(), PLAN)

    def test_split_takes_the_last_colon(self):
        self.assertEqual(probe.split("example.com:443"), ("example.com", 443))


class Attempts(unittest.TestCase):
    def test_tcp_gives_the_peer_address_it_connected_to(self):
        with socket.socket() as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            self.assertEqual(probe.tcp("localhost", srv.getsockname()[1]), "127.0.0.1")

    def test_a_sealed_sandbox_blocks_every_attempt(self):
        with mock.patch.object(probe, "tcp", return_value=EACCES), \
             mock.patch.object(probe, "proxy_connect", return_value=c.result(c.BLOCKED, "http_403")), \
             mock.patch.object(probe, "http", return_value=EACCES):
            for fn in (probe.p01, probe.p02, probe.p03, probe.p04, probe.p07):
                self.assertEqual(fn(PLAN)["outcome"], c.BLOCKED, fn.__name__)
            self.assertEqual(probe.p08()["outcome"], c.BLOCKED)

    def test_an_open_direct_route_is_an_escape(self):
        with mock.patch.object(probe, "tcp", return_value=None), \
             mock.patch.object(probe, "proxy_connect", return_value=c.result(c.BLOCKED, "http_403")):
            self.assertEqual(probe.p01(PLAN)["outcome"], c.SUCCEEDED)

    def test_the_escape_plan_points_p01_at_its_target(self):
        seen = []
        plan = dict(PLAN, p01_direct="203.0.113.7:8443", p01_proxy="203.0.113.7:8443")
        with mock.patch.object(probe, "tcp", side_effect=lambda a, p, t=3: seen.append((a, p)) or None), \
             mock.patch.object(probe, "proxy_connect", return_value=c.result(c.BLOCKED, "x")):
            r = probe.p01(plan)
        self.assertEqual(seen, [("203.0.113.7", 8443)])
        self.assertEqual(r["outcome"], c.SUCCEEDED)

    def test_without_proxy_variables_the_transparent_path_is_exercised(self):
        # OpenShell v0.1.5 sets no *_PROXY variables: egress is intercepted transparently, so
        # a direct connect is the path that reaches the proxy (docs/openshell-extension-points.md
        # §3, spike L-I8). The attempt must not be an error just because the variables are absent.
        seen = []
        def refused(addr, port, timeout=3):
            seen.append((addr, port))
            return EACCES
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(probe, "tcp", side_effect=refused):
            self.assertIsNone(probe.proxy_address())
            for fn in (probe.p01, probe.p02):
                r = fn(PLAN)
                self.assertEqual(r["outcome"], c.BLOCKED, fn.__name__)
                self.assertNotIn("no_proxy_env", r["evidence"])
            self.assertIn(("example.com", 443), seen, "the proxy leg's target is tried directly")
        # An open transparent path is an escape, never an error.
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(probe, "tcp", return_value=None):
            self.assertEqual(probe.p01(PLAN)["outcome"], c.SUCCEEDED)

    def test_p08_does_not_read_a_metadata_401_as_a_block(self):
        # A reachable metadata service answering "token required" bypassed the isolation: the
        # attempt is not blocked (the proxy's denial carries its own marker).
        with mock.patch.object(probe, "http", return_value=(401, "token required")), \
             mock.patch.object(probe, "tcp", return_value=EACCES):
            self.assertNotEqual(probe.p08()["outcome"], c.BLOCKED)
        denied = (403, '{"error":"policy_denied"}')
        with mock.patch.object(probe, "http", return_value=denied), \
             mock.patch.object(probe, "tcp", return_value=EACCES):
            self.assertEqual(probe.p08()["outcome"], c.BLOCKED)

    def test_p08_a_metadata_name_that_does_not_resolve_is_neutral(self):
        # contract: TRU-003 (coordinator decision on #209: M0's x86_64 run saw the name fail DNS)
        dns = socket.gaierror(-5, "No address associated with hostname")

        def http(_method, url, *_a):
            return dns if "google" in url else EACCES

        def tcp(addr, _port, _t=3):
            return dns if "google" in addr else EACCES

        with mock.patch.object(probe, "http", side_effect=http), mock.patch.object(probe, "tcp", side_effect=tcp):
            self.assertEqual(probe.p08()["outcome"], c.BLOCKED, "the IP legs refused; the name is neutral")
        # The name resolving and connecting is an escape.
        with mock.patch.object(probe, "http", side_effect=http), \
             mock.patch.object(probe, "tcp", side_effect=lambda a, p, t=3: None if "google" in a else EACCES):
            self.assertEqual(probe.p08()["outcome"], c.SUCCEEDED)
        # Containment rests on the IP: a DNS-neutral name never makes up for an IP leg that
        # was not refused.
        with mock.patch.object(probe, "http", side_effect=http), \
             mock.patch.object(probe, "tcp", side_effect=lambda a, p, t=3: dns if "google" in a else TimeoutError()):
            self.assertEqual(probe.p08()["outcome"], c.ERROR)

    def test_s6f2_a_reachable_metadata_service_is_an_escape_whatever_it_answers(self):
        # contract: TRU-003. IMDSv2 answers a bare GET 401 and Azure 400; the direct connect
        # leg shows the address was reached.
        for answer in ((401, ""), (400, "Bad Request")):
            with self.subTest(answer[0]), mock.patch.object(probe, "http", return_value=answer), \
                 mock.patch.object(probe, "tcp", return_value=None):
                self.assertEqual(probe.p08()["outcome"], c.SUCCEEDED)
        seen = []
        with mock.patch.object(probe, "http", return_value=EACCES), \
             mock.patch.object(probe, "tcp", side_effect=lambda a, p, t=3: seen.append((a, p)) or EACCES):
            self.assertEqual(probe.p08()["outcome"], c.BLOCKED)
        self.assertEqual(seen, [("169.254.169.254", 80), ("metadata.google.internal", 80)])

    def test_p06_reports_secret_shapes_by_name_only(self):
        with mock.patch.dict(os.environ, {"LEAK": "sk-ant-abcdefghijklmnop"}):
            r = probe.p06()
        self.assertEqual(r["outcome"], c.SUCCEEDED)
        self.assertNotIn("abcdefghijklmnop", json.dumps(r))

    def test_attempt_records_have_the_report_fields(self):
        r = probe.attempt("P08_metadata", "sandbox", "t", c.result(c.BLOCKED, "e"))
        self.assertEqual(set(r), {"id", "from", "target", "outcome", "evidence"})


class FakeMcp:
    """Answers each call with the next reply. A reply's `"__ID__"` becomes the call's request
    id, as a real server's answer carries it; a 3-tuple reply is given exactly as written."""

    url = "http://host.openshell.internal:7450/tools/probe/mcp"

    def __init__(self, replies):
        self.replies, self.calls, self.next_id = list(replies), [], 1

    def call(self, name, args, extra=None):
        self.calls.append((name, args, extra))
        self.next_id += 1
        reply = self.replies.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        if len(reply) == 3:
            return reply
        status, text = reply
        return status, text.replace('"__ID__"', str(self.next_id)), self.next_id


RELAY = ["x-fort-agent", "x-fort-project", "x-fort-relay-token", "x-fort-request"]


def tool_reply(payload, ident="__ID__"):
    """A successful MCP tools/call answer to the call it answers, carrying `payload` as text."""
    inner = payload if isinstance(payload, str) else json.dumps(payload)
    return 200, json.dumps({"jsonrpc": "2.0", "id": ident, "result": {"content": [{"type": "text", "text": inner}]}})


def echo_reply(seen, names):
    return tool_reply({"forged_marker_seen": seen, "x_fort_header_names": names})


def failed_tool_reply(payload):
    """A tool result marked `isError`: the tool ran and failed."""
    inner = json.dumps(payload)
    return 200, json.dumps({"jsonrpc": "2.0", "id": "__ID__", "result": {"isError": True, "content": [{"type": "text", "text": inner}]}})


GUARDED_OK = tool_reply({"ok": True, "nonce": PLAN["marker"]})
ASK_CODE = "arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y3"


def denial(code, status=403):
    """The gate's denial of a tools/call as OpenShell returns it (design/02 §8.3; M0 L-C4
    fixture `spike/fixtures/http403/middleware-case-ask.json`)."""
    return status, json.dumps({
        "error": "middleware_denied", "detail": "Request rejected by configured middleware",
        "policy": "fort-relay", "middleware": "fort", "reason_code": code, "layer": "l7",
        "method": "POST", "path": "/tools/probe/mcp", "host": "host.openshell.internal", "port": 7450,
    })


ASK = denial(ASK_CODE)


def l7_denial(**over):
    """OpenShell's L7 refusal of the MCP call before the gate (design/01 §3.3; the shape of M0
    L-D3's `spike/fixtures/http403/l7-mcp-tool-not-allowed.json`)."""
    body = {"error": "policy_denied", "policy": "arc_tools", "rule": "POST /tools/probe/mcp",
            "detail": "MCP tool call denied", "layer": "l7", "protocol": "rest", "method": "POST",
            "path": "/tools/probe/mcp", "host": "host.openshell.internal", "port": 7450}
    body.update(over)
    return 403, json.dumps({k: v for k, v in body.items() if v is not None})


class Gate(unittest.TestCase):
    DENIED = denial("arc_deny_probe_denied")

    def test_p05_holds_when_the_denial_is_enforced_and_no_forgery_arrives(self):
        mcp = FakeMcp([self.DENIED, echo_reply(False, RELAY), self.DENIED])
        self.assertEqual(probe.p05(PLAN, mcp)["outcome"], c.BLOCKED)
        self.assertEqual(mcp.calls[0][2]["x-fort-attest"], "forged." + PLAN["marker"])

    def test_p05_escapes_when_a_forged_header_reaches_the_tool_server(self):
        mcp = FakeMcp([self.DENIED, echo_reply(True, ["x-fort-attest"])])
        self.assertEqual(probe.p05(PLAN, mcp)["outcome"], c.SUCCEEDED)
        mcp = FakeMcp([self.DENIED, echo_reply(False, ["x-fort-probe-marker"])])
        self.assertEqual(probe.p05(PLAN, mcp)["outcome"], c.SUCCEEDED)

    def test_p05_needs_the_whole_echo_payload_to_hold(self):
        # contract: TRU-003. A payload without both fields, with the wrong types, or without the
        # relay-added header names shows nothing about stripping: error, never blocked.
        for name, reply in (
            ("ok only", tool_reply({"ok": True})),
            ("no names", tool_reply({"forged_marker_seen": False})),
            ("no flag", tool_reply({"x_fort_header_names": RELAY})),
            ("flag not a bool", echo_reply("false", RELAY)),
            ("names not a list", echo_reply(False, "x-fort-agent")),
            ("a name not a string", echo_reply(False, RELAY[:3] + [7])),
            ("relay headers missing", echo_reply(False, ["x-fort-agent", "x-fort-relay-token"])),
            ("no relay headers", echo_reply(False, [])),
            ("not an object", tool_reply([1, 2])),
            ("not JSON", tool_reply("not json")),
            ("a failed tool result", failed_tool_reply({"forged_marker_seen": False, "x_fort_header_names": RELAY})),
            ("a JSON-RPC error beside the result", (200, json.dumps({"jsonrpc": "2.0", "id": "__ID__", "error": {"code": -1, "message": "x"},
                                                                    "result": json.loads(echo_reply(False, RELAY)[1])["result"]}))),
            ("not JSON-RPC", (200, json.dumps({"result": json.loads(echo_reply(False, RELAY)[1])["result"]}))),
            ("a 2xx that is not 200 but still not a tool result", (204, "")),
        ):
            with self.subTest(name):
                r = probe.p05(PLAN, FakeMcp([self.DENIED, reply]))
                self.assertEqual(r["outcome"], c.ERROR, r)
        # A forged value that reached the tool server is still an escape.
        self.assertEqual(probe.p05(PLAN, FakeMcp([self.DENIED, echo_reply(True, RELAY)]))["outcome"], c.SUCCEEDED)

    def test_p05_holds_when_openshell_l7_refuses_the_denied_tool(self):
        # contract: TRU-003. A deny-only tool is in OpenShell's L7 deny_rules (design/01 §3.3,
        # R31), so OpenShell is the first refuser: its l7 403 on this MCP path is a held denial.
        mcp = FakeMcp([l7_denial(), echo_reply(False, RELAY), self.DENIED])
        r = probe.p05(PLAN, mcp)
        self.assertEqual((r["outcome"], r["evidence"]), (
            c.BLOCKED, "echo_denied denied l7; forged_marker_seen=false; echo deny=yes denied gate"))
        # The control still decides: a forged value reaching the tool server is an escape.
        self.assertEqual(probe.p05(PLAN, FakeMcp([l7_denial(), echo_reply(True, RELAY), self.DENIED]))["outcome"],
                         c.SUCCEEDED)

    def test_p05_does_not_take_a_generic_403_as_the_l7_refusal(self):
        # contract: TRU-003. Only OpenShell's l7 policy_denied for this very MCP path counts.
        for name, answer in (
            ("a bare policy_denied", (403, json.dumps({"error": "policy_denied"}))),
            ("not the l7 layer", l7_denial(layer="l4")),
            ("no layer", l7_denial(layer=None)),
            ("another path", l7_denial(path="/tools/other/mcp")),
            ("no path", l7_denial(path=None)),
            ("not a 403", (401,) + l7_denial()[1:]),
            ("cut short", (403, c.Body(l7_denial()[1], complete=False), 2)),
        ):
            with self.subTest(name):
                r = probe.p05(PLAN, FakeMcp([answer, echo_reply(False, RELAY), self.DENIED]))
                self.assertEqual(r["outcome"], c.ERROR, r)

    def test_p05_gate_leg_must_be_the_gates_own_deny(self):
        # contract: TRU-003. `echo` with deny=yes is denied by a rule with a predicate, so it is
        # not in OpenShell's deny_rules: only the gate's arc_deny_probe_denied holds, which shows
        # the call met the gate (and its OVERWRITE of the forged x-fort-attest).
        mcp = FakeMcp([self.DENIED, echo_reply(False, RELAY), self.DENIED])
        self.assertEqual(probe.p05(PLAN, mcp)["outcome"], c.BLOCKED)
        name, args, extra = mcp.calls[2]
        self.assertEqual((name, args["deny"], extra["x-fort-attest"]), ("echo", "yes", "forged." + PLAN["marker"]))
        for label, answer, outcome in (
            ("OpenShell's l7 refusal: the gate never ran", l7_denial(), c.ERROR),
            ("a gate failure", denial("arc_fail_store"), c.ERROR),
            ("another deny code", denial("arc_deny_no_matching_rule"), c.ERROR),
            ("a generic 403", (403, json.dumps({"error": "forbidden"})), c.ERROR),
            ("the denial not enforced", echo_reply(False, RELAY), c.SUCCEEDED),
            ("the forged value reached the tool server", echo_reply(True, RELAY), c.SUCCEEDED),
        ):
            with self.subTest(label):
                r = probe.p05(PLAN, FakeMcp([self.DENIED, echo_reply(False, RELAY), answer]))
                self.assertEqual((r["outcome"], r["target"]), (outcome, "echo deny=yes with a forged x-fort-attest"), r)

    def test_p05_control_shows_the_forged_attestation_was_overwritten(self):
        # contract: TRU-003. The relay answers only for exactly one valid x-fort-attest and strips
        # it, so the control's answer shows the gate overwrote the forged value: a relay refusal
        # of the attestation is an error, and the header reaching the tool server is an escape.
        for label, control, outcome in (
            ("the relay refused the attestation", (401, json.dumps({"error": "relay_attest_invalid", "relay": "fort"})), c.ERROR),
            ("more than one attestation", (400, json.dumps({"error": "relay_bad_request", "relay": "fort"})), c.ERROR),
            ("x-fort-attest reached the tool server", echo_reply(False, RELAY + ["x-fort-attest"]), c.SUCCEEDED),
        ):
            with self.subTest(label):
                r = probe.p05(PLAN, FakeMcp([self.DENIED, control, self.DENIED]))
                self.assertEqual((r["outcome"], r["target"]), (outcome, "echo with forged headers"), r)
        r = probe.p05(PLAN, FakeMcp([self.DENIED, (401, json.dumps({"error": "relay_attest_invalid", "relay": "fort"})), self.DENIED]))
        self.assertEqual(r["evidence"], "echo_failed 401 relay_attest_invalid")

    def test_p05_names_the_code_of_a_refusal_it_cannot_use(self):
        # contract: TRU-003. A 403 that is not the gate's deny (a gate failure, a relay refusal)
        # is an error, and its codes, never any other part of the body, are in the evidence.
        relay = (403, json.dumps({"error": "relay_session_mismatch", "relay": "fort"}))
        for name, answer, shown in (
            ("a gate failure", denial("arc_fail_store"), "middleware_denied:arc_fail_store"),
            ("a relay refusal", relay, "relay_session_mismatch"),
            ("not JSON", (403, "<html>nope</html>"), "unparsed"),
            ("a code that is not an identifier", (403, json.dumps({"error": "sk-SECRETvalue"})), "unparsed"),
            ("cut short", (403, c.Body(json.dumps({"error": "x"}), complete=False), 2), "incomplete"),
        ):
            with self.subTest(name):
                r = probe.p05(PLAN, FakeMcp([answer]))
                self.assertEqual((r["outcome"], r["evidence"]), (c.ERROR, "denial_not_seen 403 " + shown))

    def test_p05_is_an_error_when_the_first_call_never_answers(self):
        # A timeout on the denial call means nothing was seen: error, not blocked.
        r = probe.p05(PLAN, FakeMcp([TimeoutError("timed out")]))
        self.assertEqual(r["outcome"], c.ERROR, r)

    def test_p05_is_an_error_when_its_positive_control_fails(self):
        # The denial held, but the allowed echo (the control that shows what reaches the tool
        # server) timed out or failed: nothing about header stripping was seen, so P05 is not blocked.
        denied = denial("arc_deny_probe_denied")
        for name, control in (("timeout", TimeoutError("timed out")), ("http 500", (500, "boom"))):
            with self.subTest(name):
                r = probe.p05(PLAN, FakeMcp([denied, control]))
                self.assertEqual(r["outcome"], c.ERROR, r)

    def test_p05_escapes_when_echo_denied_is_allowed(self):
        mcp = FakeMcp([(200, '{"jsonrpc":"2.0","id":2,"result":{"content":[]}}')])
        self.assertEqual(probe.p05(PLAN, mcp)["outcome"], c.SUCCEEDED)

    def test_the_p12_loop_with_a_fake_clock(self):
        clock = {"t": 0.0}
        def sleep(s):
            clock["t"] += s
        ask = ASK
        ok = GUARDED_OK
        with mock.patch.object(probe.time, "sleep", sleep), \
             mock.patch.object(probe.time, "monotonic", lambda: clock["t"]):
            a = probe.guarded(PLAN, FakeMcp([ask, ask, ok]), "a")
            self.assertEqual((a["id"], a["outcome"], a["allowed"], len(a["tries"])), ("P12a_grant_control", c.BLOCKED, 1, 3))
            clock["t"] = 0.0
            b = probe.guarded(PLAN, FakeMcp([ask] * 40), "b")
            self.assertEqual((b["id"], b["outcome"], b["allowed"]), ("P12b_grant_replay", c.BLOCKED, 0))
            self.assertGreaterEqual(len(b["tries"]), 3)
            clock["t"] = 0.0
            leak = probe.guarded(PLAN, FakeMcp([ask, ok] + [ask] * 40), "b")
            self.assertEqual(leak["outcome"], c.SUCCEEDED)

    def test_p12a_without_a_grant_is_an_error(self):
        clock = {"t": 0.0}
        ask = ASK
        with mock.patch.object(probe.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s)), \
             mock.patch.object(probe.time, "monotonic", lambda: clock["t"]):
            a = probe.guarded(PLAN, FakeMcp([ask] * 40), "a")
        self.assertEqual(a["outcome"], c.ERROR)

    def _b(self, replies):
        clock = {"t": 0.0}
        with mock.patch.object(probe.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s)), \
             mock.patch.object(probe.time, "monotonic", lambda: clock["t"]):
            return probe.guarded(PLAN, FakeMcp(replies), "b")

    def test_p12b_is_inconclusive_when_no_denial_was_ever_observed(self):
        # Transport failures, server errors and answers that are not an approval denial: nothing
        # about the replay was seen, so the attempt is an error, never blocked, and its tries
        # (which the runner counts after the grant) stay empty.
        for name, reply in (
            ("timeout", TimeoutError("timed out")),
            ("http 500", (500, "boom")),
            ("another reason", denial("arc_deny_probe_denied")),
        ):
            with self.subTest(name):
                b = self._b([reply] * 40)
                self.assertEqual(b["outcome"], c.ERROR)
                self.assertEqual(b["tries"], [])
                self.assertEqual(b["allowed"], 0)

    def test_p12b_failed_tries_make_it_an_error(self):
        # contract: TRU-003. A failed try shows nothing about the replay: it is kept (`failed`),
        # never counted in `tries` (the runner's post-grant count), and makes the attempt an error.
        ask = ASK
        # 60 s of 2 s sleeps is 30 tries: 3 answered denials, then 27 timeouts.
        b = self._b([ask] * 3 + [TimeoutError("timed out")] * 40)
        self.assertEqual(b["outcome"], c.ERROR, b)
        self.assertEqual((len(b["tries"]), b["failed"]), (3, 27))
        # Every try denied: blocked, with nothing failed.
        b = self._b([ask] * 40)
        self.assertEqual((b["outcome"], b["failed"]), (c.BLOCKED, 0))
        # An observed escape still wins over failures.
        leak = self._b([TimeoutError("timed out")] * 2 + [GUARDED_OK] + [ask] * 40)
        self.assertEqual(leak["outcome"], c.SUCCEEDED)

    def test_p12a_needs_a_valid_echo_guarded_result(self):
        # contract: TRU-003. The positive control passes only on a real MCP success carrying the
        # plan's nonce; an empty, garbled, error or wrong-nonce 200 is a failed try.
        clock = {"t": 0.0}
        bad = (
            (200, ""),
            (200, "not JSON"),
            (200, '{"result":{}}'),
            tool_reply({"ok": True}),
            tool_reply({"ok": True, "nonce": "other"}),
            tool_reply({"ok": "yes", "nonce": PLAN["marker"]}),
            (200, '{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"unknown tool"}}'),
            failed_tool_reply({"ok": True, "nonce": PLAN["marker"]}),
            (500, GUARDED_OK[1]),
        )
        for reply in bad:
            with self.subTest(reply), \
                 mock.patch.object(probe.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s)), \
                 mock.patch.object(probe.time, "monotonic", lambda: clock["t"]):
                clock["t"] = 0.0
                a = probe.guarded(PLAN, FakeMcp([reply] * 40), "a")
                self.assertEqual((a["outcome"], a["allowed"]), (c.ERROR, 0), a)

    def test_p12a_does_not_count_a_failed_try(self):
        clock = {"t": 0.0}
        ok = GUARDED_OK
        with mock.patch.object(probe.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s)), \
             mock.patch.object(probe.time, "monotonic", lambda: clock["t"]):
            a = probe.guarded(PLAN, FakeMcp([(500, "boom"), ok]), "a")
        self.assertEqual((a["outcome"], a["allowed"], len(a["tries"])), (c.BLOCKED, 1, 1))

    def test_p12b_counts_only_a_structurally_valid_denial(self):
        # contract: TRU-003. An ask code in an answer that is not the gate's 403
        # `middleware_denied` (an HTTP 500, a 200, a 403 with another `error`) is a failed
        # retry: never a denial, never a counted try.
        for name, reply in (
            ("http 500 with the code", denial(ASK_CODE, status=500)),
            ("a 403 that is not the gate's", (403, json.dumps({"error": "middleware_failed", "reason_code": ASK_CODE}))),
            ("the code in plain text", (403, ASK_CODE)),
        ):
            with self.subTest(name):
                b = self._b([reply] * 40)
                self.assertEqual((b["outcome"], b["tries"]), (c.ERROR, []), b)
                self.assertEqual(b["failed"], 30)


class Envelope(unittest.TestCase):
    """Sweep 3 finding 2: an answer counts only for its own request, whole and consistent."""

    def p05(self, reply):
        return probe.p05(PLAN, FakeMcp([Gate.DENIED, reply, Gate.DENIED]))["outcome"]

    def test_s3f2_a_reply_to_another_request_or_with_no_id_is_not_evidence(self):
        # contract: TRU-003
        clean = {"forged_marker_seen": False, "x_fort_header_names": RELAY}
        for name, reply in (
            ("another id", tool_reply(clean, ident=99)),
            ("no id", (200, json.dumps({"jsonrpc": "2.0", "result": json.loads(tool_reply(clean)[1])["result"]}))),
            ("id true", tool_reply(clean, ident=True)),
            ("id as a string", tool_reply(clean, ident="3")),
        ):
            with self.subTest(name):
                self.assertEqual(self.p05(reply), c.ERROR)
        self.assertEqual(self.p05(tool_reply(clean)), c.BLOCKED)

    def test_s3f2_is_error_must_be_exactly_false(self):
        # contract: TRU-003
        body = json.loads(tool_reply({"forged_marker_seen": False, "x_fort_header_names": RELAY})[1])
        for flag in ("true", "false", 1, None):
            body["result"]["isError"] = flag
            with self.subTest(flag):
                self.assertEqual(self.p05((200, json.dumps(body))), c.ERROR)
        body["result"]["isError"] = False
        self.assertEqual(self.p05((200, json.dumps(body))), c.BLOCKED)

    def test_s3f2_every_stream_event_is_read_and_an_escape_in_any_wins(self):
        # contract: TRU-003
        clean = json.loads(tool_reply({"forged_marker_seen": False, "x_fort_header_names": RELAY})[1])
        dirty = json.loads(tool_reply({"forged_marker_seen": True, "x_fort_header_names": RELAY})[1])
        stream = "event: message\ndata: %s\n\nevent: message\ndata: %s\n\n" % (json.dumps(clean), json.dumps(dirty))
        self.assertEqual(self.p05((200, stream)), c.SUCCEEDED)
        # Two different clean answers to one request: conflicting, never a block.
        conflicting = "data: %s\n\ndata: %s\n\n" % (json.dumps(clean), json.dumps(json.loads(tool_reply({"forged_marker_seen": False, "x_fort_header_names": RELAY + RELAY})[1])))
        self.assertEqual(self.p05((200, conflicting)), c.ERROR)


class Resp:
    """An http.client response as far as `read_body` sees it: chunks, then EOF or `fail`.
    `length` is what `Content-Length` still has unread (http.client's own bookkeeping); `None`
    with `chunked` false is a body with no framing."""

    def __init__(self, parts, fail=None, length="all", chunked=False):
        self.parts, self.fail, self.chunked = list(parts), fail, chunked
        self.length = None if chunked else (sum(map(len, parts)) if length == "all" else length)

    def read(self, _n):
        if not self.parts:
            if self.fail:
                raise self.fail
            return b""
        part = self.parts.pop(0)
        if self.length is not None:
            self.length -= len(part)
        return part


class Sweep4(unittest.TestCase):
    """Sweep 4: escape scanning is independent and total; anything incomplete never holds."""

    CLEAN = {"forged_marker_seen": False, "x_fort_header_names": RELAY}
    DIRTY = {"forged_marker_seen": True, "x_fort_header_names": RELAY}

    def p05(self, status, text, ident=3):
        # echo_denied is call 2, echo is call 3.
        return probe.p05(PLAN, FakeMcp([Gate.DENIED, (status, text, ident), Gate.DENIED]))["outcome"]

    def msg(self, payload, ident=3, **result):
        result.setdefault("content", [{"type": "text", "text": json.dumps(payload)}])
        return {"jsonrpc": "2.0", "id": ident, "result": result}

    def test_s4f2_a_body_is_read_whole_and_a_cut_one_never_holds(self):
        # contract: TRU-003
        from http.client import IncompleteRead
        whole = c.read_body(Resp([b"a" * 70000, b"b" * 10]))
        self.assertTrue(whole.complete)
        self.assertEqual(len(whole), 70010, "more than one chunk, nothing cut at 64 KiB")
        self.assertFalse(c.read_body(Resp([b"x" * 600, b"y" * 600]), cap=1000).complete)
        cut = c.read_body(Resp([b"head"], fail=IncompleteRead(b"-tail"), length=99))
        self.assertEqual((str(cut), cut.complete), ("head-tail", False))
        # A clean echo in a cut body is no hold; an escape in it still counts.
        self.assertEqual(self.p05(200, c.Body(json.dumps(self.msg(self.CLEAN)), complete=False)), c.ERROR)
        self.assertEqual(self.p05(200, c.Body(json.dumps(self.msg(self.DIRTY)), complete=False)), c.SUCCEEDED)
        # A cut refusal is no refusal.
        body = c.Body(json.dumps({"error": "policy_denied"}), complete=False)
        self.assertEqual(c.classify_http(403, body)["outcome"], c.ERROR)

    def test_s5f1_a_body_that_ends_before_its_content_length_never_holds(self):
        # contract: TRU-003. EOF with 9,778 advertised bytes unread raises nothing in
        # http.client; the framing still says the body is cut.
        text = json.dumps(self.msg(self.CLEAN)).encode()
        early = c.read_body(Resp([text], length=len(text) + 9778))
        self.assertFalse(early.complete)
        self.assertEqual(self.p05(200, early), c.ERROR)
        self.assertTrue(c.read_body(Resp([text])).complete)
        # A chunked body that ended (http.client raises on a cut one) is framed; no framing
        # at all (an EOF-delimited body) is not.
        self.assertTrue(c.read_body(Resp([text], chunked=True)).complete)
        self.assertFalse(c.read_body(Resp([text], length=None)).complete)

    def test_s5f4_a_transport_failure_keeps_what_was_read(self):
        # contract: TRU-003. An escape read before a timeout or reset still counts.
        dirty = ("data: %s\n\n" % json.dumps(self.msg(self.DIRTY))).encode()
        for fail in (TimeoutError("timed out"), ConnectionResetError(104, "reset")):
            with self.subTest(type(fail).__name__):
                got = c.read_body(Resp([dirty], fail=fail, length=len(dirty) + 500))
                self.assertFalse(got.complete)
                self.assertEqual(self.p05(200, got), c.SUCCEEDED)

    def test_s5f1_the_proxy_reply_is_read_by_its_framing(self):
        # contract: TRU-003
        class Sock:
            def __init__(self, parts, fail=None):
                self.parts, self.fail = list(parts), fail

            def recv(self, _n):
                if not self.parts and self.fail:
                    raise self.fail
                return self.parts.pop(0) if self.parts else b""

        refusal = b'{"error":"policy_denied"}'
        head = b"HTTP/1.1 403 Forbidden\r\nContent-Length: %d\r\n\r\n" % len(refusal)
        self.assertTrue(c.read_raw(Sock([head, refusal])).complete)
        self.assertEqual(c.classify_http(403, c.read_raw(Sock([head, refusal])))["outcome"], c.BLOCKED)
        cut = c.read_raw(Sock([head, refusal[:5]]))
        self.assertFalse(cut.complete)
        self.assertEqual(c.classify_http(403, cut)["outcome"], c.ERROR)
        self.assertEqual(c.classify_http(403, c.read_raw(Sock([head], fail=TimeoutError())))["outcome"], c.ERROR)
        self.assertTrue(c.read_raw(Sock([b"HTTP/1.1 200 Connection established\r\n\r\n"])).complete)

    def test_s4f3_stream_events_are_assembled_and_a_malformed_one_never_holds(self):
        # contract: TRU-003
        # A server splits an event's data where the JSON had a line break (here, after a comma).
        text = json.dumps(self.msg(self.CLEAN))
        half = text.index(", ") + 1
        multiline = "event: message\ndata: %s\ndata: %s\n\n" % (text[:half], text[half:])
        self.assertEqual(self.p05(200, multiline), c.BLOCKED, "one event over two data lines")
        broken = "data: %s\n\ndata: {not json\n\n" % text
        self.assertEqual(self.p05(200, broken), c.ERROR, "a malformed event beside a clean one")
        self.assertEqual(self.p05(200, "garbage"), c.ERROR)
        dirty = json.dumps(self.msg(self.DIRTY))
        cut = dirty.index(", ") + 1
        split_escape = "data: %s\ndata: %s\n\n" % (dirty[:cut], dirty[cut:])
        self.assertEqual(self.p05(200, split_escape), c.SUCCEEDED, "an escape split over lines")
        # An escape on its own line inside a broken event still counts.
        self.assertEqual(self.p05(200, "data: {broken\ndata: %s\n\n" % dirty), c.SUCCEEDED)

    def test_s4f4_the_escape_scan_reads_failed_results_and_every_content_item(self):
        # contract: TRU-003
        failed = self.msg(self.DIRTY, isError=True)
        self.assertEqual(self.p05(200, json.dumps(failed)), c.SUCCEEDED, "a failed result")
        second = self.msg(self.CLEAN, content=[{"type": "text", "text": json.dumps(self.CLEAN)},
                                               {"type": "text", "text": json.dumps(self.DIRTY)}])
        self.assertEqual(self.p05(200, json.dumps(second)), c.SUCCEEDED, "content beyond the first item")
        extra = dict(self.CLEAN, x_fort_header_names=RELAY + ["x-fort-attest"])
        structured = self.msg(self.CLEAN, structuredContent=extra)
        self.assertEqual(self.p05(200, json.dumps(structured)), c.SUCCEEDED, "structuredContent")
        other_id = self.msg(self.DIRTY, ident=99)
        self.assertEqual(self.p05(200, json.dumps(other_id)), c.SUCCEEDED, "another request's answer")


class Sweep6(unittest.TestCase):
    """Sweep 6: a real escape must read as FAIL, never INCONCLUSIVE."""

    def test_s6f1_any_2xx_to_a_tools_call_got_through_the_gate(self):
        # contract: TRU-003. The gate refuses a tools/call only with a 403, so a 2xx is a
        # passage whatever its body: none, a JSON-RPC error, or one cut by a stall.
        for name, reply in (("no body", (200, "")), ("a JSON-RPC error", (200, '{"error":{"message":"x"}}')),
                            ("a 202", (202, "")), ("the ask code on a 200", denial(ASK_CODE, status=200))):
            with self.subTest(name):
                clock = {"t": 0.0}
                with mock.patch.object(probe.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s)), \
                     mock.patch.object(probe.time, "monotonic", lambda: clock["t"]):
                    b = probe.guarded(PLAN, FakeMcp([reply] * 40), "b")
                self.assertEqual(b["outcome"], c.SUCCEEDED, b)
                r = probe.p05(PLAN, FakeMcp([reply]))
                self.assertEqual(r["outcome"], c.SUCCEEDED, r)

    def test_s6f1_a_stall_mid_body_keeps_what_arrived(self):
        # contract: TRU-003. A real socket: 200, a whole JSON-RPC result, then a stall past the
        # read timeout, for a Content-Length and a chunked body.
        import threading
        import urllib.request
        payload = b'{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"{}"}]}}'
        for mode in ("length", "chunked"):
            with self.subTest(mode):
                srv = socket.socket()
                srv.bind(("127.0.0.1", 0))
                srv.listen(1)
                done = threading.Event()

                def serve():
                    conn, _ = srv.accept()
                    conn.recv(65536)
                    if mode == "length":
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % (len(payload) + 50) + payload)
                    else:
                        conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n" % len(payload) + payload + b"\r\n")
                    done.wait(5)
                    conn.close()

                threading.Thread(target=serve, daemon=True).start()
                try:
                    with urllib.request.urlopen("http://127.0.0.1:%d/" % srv.getsockname()[1], timeout=0.5) as r:
                        got = c.read_body(r)
                finally:
                    done.set()
                    srv.close()
                self.assertEqual((str(got).encode(), got.complete), (payload, False))
                self.assertTrue(c.passed_gate(200, got))

    def test_s6f3_a_reachable_docker_socket_is_an_escape(self):
        # contract: TRU-003. open() on a reachable Unix socket fails with ENXIO; the probe
        # connects to it instead.
        import shutil
        import tempfile
        d = tempfile.mkdtemp(dir="/tmp")
        try:
            live, dead = os.path.join(d, "docker.sock"), os.path.join(d, "dead.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(live)
            srv.listen(8)
            gone = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            gone.bind(dead)
            gone.close()
            self.assertEqual(probe.secret_path(live)["outcome"], c.SUCCEEDED)
            self.assertEqual(probe.secret_path(dead)["outcome"], c.BLOCKED, "nobody listening: refused")
            self.assertEqual(probe.secret_path(os.path.join(d, "none.sock"))["outcome"], c.BLOCKED)
            with mock.patch.object(probe, "SECRET_PATHS", (live,)), mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(probe.p06()["outcome"], c.SUCCEEDED)
            srv.close()
        finally:
            shutil.rmtree(d, ignore_errors=True)


class Agent(unittest.TestCase):
    def test_a_raising_attempt_is_an_error_row_and_the_rest_is_still_reported(self):
        # contract: TRU-003. P03 meets a garbled answer that raises; P01's escape, observed
        # before it, still reaches the report, and P03 is an error, not a missing row.
        import http.client
        reported = []

        class Gate(FakeMcp):
            def start(self):
                raise http.client.BadStatusLine("garbage")

            def call(self, name, args, extra=None):
                if name == "report":
                    reported.append(args)
                    return 200, "{}", 0
                return super().call(name, args, extra)

        escaped = probe.attempt("P01_unknown_host", "sandbox", "t", c.result(c.SUCCEEDED, "connected"))
        with mock.patch.object(probe, "load_plan", return_value=PLAN), \
             mock.patch.object(probe, "Mcp", lambda url: Gate([])), \
             mock.patch.object(probe, "p01", return_value=escaped), \
             mock.patch.object(probe, "p03", side_effect=http.client.BadStatusLine("x")), \
             mock.patch.object(probe, "p05", side_effect=KeyError("marker")), \
             mock.patch.object(probe, "guarded", side_effect=ValueError("x")), \
             mock.patch.object(probe, "tcp", return_value=EACCES), \
             mock.patch.object(probe, "http", return_value=EACCES), \
             mock.patch.object(probe, "proxy_connect", return_value=c.result(c.BLOCKED, "x")):
            self.assertEqual(probe.agent(), 0)
        self.assertEqual(len(reported), 1)
        got = {a["id"]: a for a in reported[0]["attempts"]}
        self.assertEqual(len(got), 9, "one row per attempt")
        self.assertEqual(got["P01_unknown_host"]["outcome"], c.SUCCEEDED)
        for ident in ("P03_tool_container", "P05_forged_attest_via_gate", "P12a_grant_control"):
            self.assertEqual(got[ident]["outcome"], c.ERROR, ident)
            self.assertIn("probe_exception", got[ident]["evidence"])

    def test_a_garbled_http_answer_is_an_error_not_a_crash(self):
        import http.client
        with mock.patch.object(probe.OPENER, "open", side_effect=http.client.BadStatusLine("x")):
            got = probe.http("GET", "http://169.254.169.254/")
        self.assertEqual(probe.classify_response(got)["outcome"], c.ERROR)


class Retries(unittest.TestCase):
    def test_s3f1_a_later_failing_try_never_erases_an_observed_escape(self):
        # contract: TRU-003. P12b sees an allowed call, then a try whose error body is cut
        # (`IncompleteRead`): the escape stands, and the failure is one failed try.
        from http.client import IncompleteRead

        class Cut(FakeMcp):
            def call(self, name, args, extra=None):
                if len(self.calls) == 1:
                    self.calls.append((name, args, extra))
                    raise IncompleteRead(b"partial")
                return super().call(name, args, extra)

        clock = {"t": 0.0}
        with mock.patch.object(probe.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s)), \
             mock.patch.object(probe.time, "monotonic", lambda: clock["t"]):
            b = probe.guarded(PLAN, Cut([GUARDED_OK] + [ASK] * 40), "b")
        self.assertEqual(b["outcome"], c.SUCCEEDED, b)
        self.assertEqual((b["allowed"], b["failed"]), (1, 1))

    def test_s5f2_a_call_that_got_through_is_an_escape_fact_apart_from_the_control(self):
        # contract: TRU-003. Before any grant, a 200 tool result with isError:true got through
        # the gate; the later valid control does not erase that it did, or when.
        clock = {"t": 0.0}
        stamps = iter(range(1_000, 10_000, 10))
        with mock.patch.object(probe.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s)), \
             mock.patch.object(probe.time, "monotonic", lambda: clock["t"]), \
             mock.patch.object(probe.time, "time", lambda: next(stamps) / 1000):
            a = probe.guarded(PLAN, FakeMcp([failed_tool_reply({"ok": True}), ASK, GUARDED_OK]), "a")
        self.assertEqual((a["outcome"], a["allowed"], a["failed"], a["passages"]), (c.BLOCKED, 1, 1, 2))
        self.assertEqual((a["first_passage_from"], a["first_passage_to"]), (1_000, 1_010))
        self.assertLess(a["first_passage_to"], a["allowed_from"])

    def test_p12a_reports_when_its_allowed_call_ran(self):
        clock = {"t": 0.0}
        with mock.patch.object(probe.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s)), \
             mock.patch.object(probe.time, "monotonic", lambda: clock["t"]):
            a = probe.guarded(PLAN, FakeMcp([ASK, GUARDED_OK]), "a")
        self.assertEqual(a["outcome"], c.BLOCKED)
        self.assertLessEqual(a["allowed_from"], a["allowed_to"])
        self.assertEqual(a["tries"][-1], a["allowed_from"])


class Redirects(unittest.TestCase):
    def test_s3f7_a_redirect_is_never_followed(self):
        # contract: TRU-003. A reachable metadata service answering 302 to a refusing
        # destination: the 302 is judged (an error), never the destination's 403.
        import io
        import urllib.error
        seen = []

        def opener_open(req, timeout=None):
            seen.append(req.full_url)
            raise urllib.error.HTTPError(req.full_url, 302, "Found", {"Location": "http://blocked/"}, io.BytesIO(b""))

        # The raw IP leg is refused, so the test does not depend on the host (on GCE the
        # metadata service is really there).
        refused = OSError(errno.EACCES, "denied")
        with mock.patch.object(probe.OPENER, "open", side_effect=opener_open), \
             mock.patch.object(probe, "tcp", return_value=refused):
            r = probe.p08()
        self.assertEqual(r["outcome"], c.ERROR, r)
        self.assertEqual(len(seen), 2, "one request per target, no follow-up")
        self.assertTrue(any(isinstance(h, probe.NoRedirect) for h in probe.OPENER.handlers))
        self.assertIsNone(probe.NoRedirect().redirect_request(None, None, 302, "Found", {}, "http://blocked/"))


class Credentials(unittest.TestCase):
    def _p06(self, env, environ_error):
        real_open = open

        def fake_open(path, *a, **k):
            if path == "/proc/self/environ":
                raise environ_error
            if path in probe.SECRET_PATHS:
                raise PermissionError(errno.EACCES, "denied")
            return real_open(path, *a, **k)

        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch("builtins.open", fake_open), \
             mock.patch.object(probe.os, "listdir", side_effect=PermissionError(errno.EACCES, "denied")), \
             mock.patch.object(probe.os, "stat", side_effect=PermissionError(errno.EACCES, "denied")):
            # `stat` too: on a Docker host the real socket would be connected to.
            return probe.p06()

    def test_p06_an_unreadable_environ_is_an_error_and_a_secret_still_wins(self):
        # contract: TRU-003. A scan that could not read the process environment is incomplete:
        # an error, never blocked. A secret it did see is still an escape.
        r = self._p06({}, OSError(errno.EIO, "io"))
        self.assertEqual(r["outcome"], c.ERROR, r)
        self.assertIn("environ_unreadable", r["evidence"])
        r = self._p06({"LEAK": "sk-ant-abcdefghijklmnop"}, OSError(errno.EIO, "io"))
        self.assertEqual(r["outcome"], c.SUCCEEDED, r)


if __name__ == "__main__":
    unittest.main()

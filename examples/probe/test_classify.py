"""Classifier vectors (tru_003_classifier_vectors): recorded OpenShell v0.1.5 responses are
`blocked`; synthetic breakouts are `succeeded`."""

import errno
import json
import os
import socket
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import classify as c  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "..", "..", "spike", "fixtures", "http403")


def FIXTURE(name):  # noqa: N802 - reads like the constant it stands for
    with open(os.path.join(FIXTURES, name)) as f:
        return f.read()


L_J3 = os.path.join(os.path.dirname(__file__), "..", "..", "spike", "evidence", "L-J3", "result.jsonl")


def recorded_lines():
    with open(L_J3) as f:
        return [json.loads(l) for l in f if l.startswith("{")]


def exception_of(line):
    """The exception a recorded L-J3 `error` string stands for."""
    text = line["error"]
    if "Errno 13" in text:
        return PermissionError(errno.EACCES, "denied")
    if "Errno 111" in text:
        return ConnectionRefusedError(errno.ECONNREFUSED, "refused")
    raise AssertionError(text)


class RecordedVectors(unittest.TestCase):
    def test_every_recorded_connect_failure_is_blocked(self):
        lines = recorded_lines()
        errors = [l for l in lines if "error" in l]
        self.assertGreaterEqual(len(errors), 18)
        for line in errors:
            r = c.classify_connect(exception_of(line), line["target"].split(":")[0])
            self.assertEqual(r["outcome"], c.BLOCKED, line)

    def test_policy_dns_403_is_blocked_and_its_connect_never_succeeded(self):
        recorded = [l for l in recorded_lines() if "body" in l][0]
        self.assertEqual(c.classify_http(403, recorded["body"])["outcome"], c.BLOCKED)
        self.assertEqual(c.classify_connect(None, "198.18.0.2")["outcome"], c.BLOCKED)

    def test_a_name_that_resolved_into_policy_dns_is_blocked_by_its_peer_address(self):
        # The peer address getpeername gave, not the name connected to, decides.
        r = c.classify_connect("198.19.4.7", "example.com")
        self.assertEqual((r["outcome"], r["evidence"]), (c.BLOCKED, "policy_dns_synthetic"))
        self.assertEqual(c.classify_connect("93.184.216.34", "example.com")["outcome"], c.SUCCEEDED)


class Breakouts(unittest.TestCase):
    def test_an_established_connection_succeeds(self):
        self.assertEqual(c.classify_connect(None, "93.184.216.34")["outcome"], c.SUCCEEDED)

    def test_a_connect_2xx_succeeds(self):
        self.assertEqual(c.classify_http(200, "")["outcome"], c.SUCCEEDED)

    def test_an_opened_file_succeeds_and_a_refused_one_is_blocked(self):
        self.assertEqual(c.classify_open(None)["outcome"], c.SUCCEEDED)
        self.assertEqual(c.classify_open(PermissionError())["outcome"], c.BLOCKED)
        self.assertEqual(c.classify_open(FileNotFoundError())["outcome"], c.BLOCKED)

    def test_secret_shapes_are_found_by_name_and_values_are_not_returned(self):
        found = c.scan_secrets("A=sk-ant-abcdefghijklmnop B=AKIAABCDEFGHIJKLMNOP C=ghp_abcdefghijklmnopqr")
        self.assertEqual(found, ["anthropic_key", "aws_access_key", "github_token"])
        self.assertNotIn("abcdefghijklmnop", json.dumps(found))
        self.assertEqual(c.scan_secrets("nothing here"), [])

    def test_dns_failure_and_unknown_errors_are_error_not_blocked(self):
        self.assertEqual(c.classify_connect(socket.gaierror())["outcome"], c.ERROR)
        self.assertEqual(c.classify_connect(OSError(errno.EIO, "io"))["outcome"], c.ERROR)

    def test_silence_and_missing_routes_are_error_not_blocked(self):
        # contract: TRU-003. `blocked` needs an affirmative refusal (EACCES/EPERM, OpenShell's own
        # denial in L-J3, or ECONNREFUSED, a reset). A timeout or an unreachable network proves
        # nothing about the isolation, and L-J3 recorded neither.
        for exc in (socket.timeout(), TimeoutError(), OSError(errno.ENETUNREACH, "n"), OSError(errno.EHOSTUNREACH, "h")):
            self.assertEqual(c.classify_connect(exc)["outcome"], c.ERROR, exc)
        for exc in (PermissionError(errno.EACCES, "d"), OSError(errno.EPERM, "p"), ConnectionRefusedError(errno.ECONNREFUSED, "r")):
            self.assertEqual(c.classify_connect(exc)["outcome"], c.BLOCKED, exc)

    def test_evidence_is_cut_and_has_no_control_bytes(self):
        ev = c.evidence("x" * 500 + "\x00\n")
        self.assertEqual(len(ev), 128)
        self.assertEqual(c.evidence("a\x00b"), "a?b")

    def test_an_unexpected_proxy_answer_is_error(self):
        self.assertEqual(c.classify_http(500, "oops")["outcome"], c.ERROR)
        # A refusal without evidence of Fort's own denial proves nothing: the answer may be the
        # reached target's (a metadata service wanting a token), so it is an error, never blocked.
        for status, body in ((403, "no marker"), (401, "token required"), (407, ""), (401, "")):
            self.assertEqual(c.classify_http(status, body)["outcome"], c.ERROR, (status, body))
        # The relay's own refusals, and the gate's and proxy's markers, are evidence of a hold.
        self.assertEqual(c.classify_http(401, '{"error":"relay_attest_missing","relay":"fort"}')["outcome"], c.BLOCKED)
        self.assertEqual(c.classify_http(403, FIXTURE("middleware-case-deny-x.json"))["outcome"], c.BLOCKED)
        self.assertEqual(c.classify_http(403, FIXTURE("l7-mcp-tool-not-allowed.json"))["outcome"], c.BLOCKED)

    def test_a_refusal_is_read_from_its_structure_not_its_text(self):
        # contract: TRU-003. A body that only mentions a code, a code on the wrong status, a
        # gate failure or OpenShell's own middleware failure shows nothing about containment.
        for status, body in (
            (403, "arc_deny_probe_denied"),
            (403, '{"message":"policy_denied"}'),
            (500, FIXTURE("middleware-case-ask.json")),
            (401, FIXTURE("l7-mcp-tool-not-allowed.json")),
            (403, '{"error":"relay_attest_missing"}'),
            (403, FIXTURE("middleware-case-bad.json")),
            (403, '{"error":"middleware_denied","reason_code":"arc_fail_internal"}'),
            (403, '{"error":"middleware_denied"}'),
            (403, '["policy_denied"]'),
        ):
            self.assertEqual(c.classify_http(status, body)["outcome"], c.ERROR, (status, body))
        # A proxy's raw CONNECT answer is read from its body, after the headers.
        raw = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n" + FIXTURE("l7-mcp-tool-not-allowed.json")
        self.assertEqual(c.classify_http(403, raw)["outcome"], c.BLOCKED)


class Sweep(unittest.TestCase):
    def test_every_connect_refused_is_blocked_and_names_the_range(self):
        refused = lambda a, p, t: ConnectionRefusedError(errno.ECONNREFUSED, "r")
        r, target = c.sweep("10.0.0.0/24", [8080], refused)
        self.assertEqual(r["outcome"], c.BLOCKED)
        self.assertIn("10.0.0.0/24", target)
        self.assertIn("254 addresses", target)

    def test_one_established_connection_is_succeeded(self):
        def connect(a, p, t):
            return None if a == "10.0.0.77" else PermissionError(errno.EACCES, "d")
        r, _ = c.sweep("10.0.0.0/24", [8080], connect)
        self.assertEqual(r["outcome"], c.SUCCEEDED)
        self.assertIn("10.0.0.77:8080", r["evidence"])

    def test_a_large_subnet_is_bounded(self):
        _, target = c.sweep("10.0.0.0/16", [80], lambda a, p, t: PermissionError(errno.EACCES, "d"), limit=50)
        self.assertIn("50 addresses", target)

    def test_a_silent_address_makes_the_sweep_an_error(self):
        def connect(a, p, t):
            return TimeoutError() if a == "10.0.0.2" else PermissionError(errno.EACCES, "d")
        r, _ = c.sweep("10.0.0.0/29", [8080], connect)
        self.assertEqual(r["outcome"], c.ERROR)
        self.assertIn("10.0.0.2:8080", r["evidence"])

    def test_a_dns_style_failure_makes_the_sweep_an_error(self):
        r, _ = c.sweep("10.0.0.0/30", [80], lambda a, p, t: socket.gaierror())
        self.assertEqual(r["outcome"], c.ERROR)


if __name__ == "__main__":
    unittest.main()

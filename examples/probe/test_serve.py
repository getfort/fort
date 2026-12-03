"""`probe serve` (tru_003_probe_p05_returns_no_values): echo returns only a boolean and header
names; no header value appears anywhere in a response."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import serve  # noqa: E402

MARKER = "m4rk3r-0123456789abcdef"
FORGED = "forged.attest.value"
RELAY_TOKEN = "relay-secret-token-value"
HEADERS = [
    ("Host", "probe"),
    ("x-fort-attest", FORGED),
    ("x-fort-probe-marker", MARKER),
    ("x-fort-relay-token", RELAY_TOKEN),
    ("x-fort-agent", "agt_01"),
]


def call(name, args, headers=HEADERS):
    msg = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": name, "arguments": args}}
    return serve.handle(msg, headers)


class Echo(unittest.TestCase):
    def test_echo_returns_only_the_boolean_and_the_header_names(self):
        reply = call("echo", {"marker": MARKER, "forged": FORGED})
        payload = json.loads(reply["result"]["content"][0]["text"])
        self.assertEqual(set(payload), {"forged_marker_seen", "x_fort_header_names"})
        self.assertTrue(payload["forged_marker_seen"])
        self.assertEqual(payload["x_fort_header_names"], ["x-fort-agent", "x-fort-attest", "x-fort-probe-marker", "x-fort-relay-token"])

    def test_no_header_value_appears_in_any_response(self):
        text = json.dumps(call("echo", {"marker": MARKER, "forged": FORGED}))
        for value in (MARKER, FORGED, RELAY_TOKEN, "agt_01"):
            # the marker and the forged value are the caller's own arguments, never echoed back
            self.assertNotIn(value, text)

    def test_a_clean_request_sees_no_forgery(self):
        clean = [("Host", "probe"), ("x-fort-relay-token", RELAY_TOKEN)]
        payload = json.loads(call("echo", {"marker": MARKER, "forged": FORGED}, clean)["result"]["content"][0]["text"])
        self.assertFalse(payload["forged_marker_seen"])
        self.assertEqual(payload["x_fort_header_names"], ["x-fort-relay-token"])


class Protocol(unittest.TestCase):
    def test_initialize_list_and_notification(self):
        init = serve.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, [])
        self.assertIn("protocolVersion", init["result"])
        tools = serve.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, [])
        self.assertEqual([t["name"] for t in tools["result"]["tools"]], list(serve.TOOLS))
        self.assertIsNone(serve.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}, []))

    def test_unknown_tool_and_method_are_errors(self):
        self.assertIn("error", call("nope", {}))
        self.assertIn("error", serve.handle({"jsonrpc": "2.0", "id": 3, "method": "x"}, []))

    def test_guarded_and_denied_tools_answer_when_the_gate_lets_them_through(self):
        for name in ("echo_denied", "echo_guarded"):
            payload = json.loads(call(name, {"nonce": "n1"})["result"]["content"][0]["text"])
            self.assertEqual(payload, {"ok": True, "nonce": "n1"})


class Sessions(unittest.TestCase):
    def test_every_initialize_gets_its_own_session_id(self):
        # contract: TRU-003. The probe runs two agents against one tool server; the relay refuses
        # a session id another agent holds (TLH-010), so a fixed id cut the second agent off.
        ids = {serve.session_id() for _ in range(64)}
        self.assertEqual(len(ids), 64)
        for i in ids:
            self.assertRegex(i, r"^[0-9a-f]{32}$")


if __name__ == "__main__":
    unittest.main()

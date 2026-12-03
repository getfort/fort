import json

import pytest
from conftest import ASK_ID, denied

from sre_agent.fort_errors import (
    ConfigError, StopSignal, TransientError, check_handshake, classify_call,
)


def classify(response):
    return classify_call(response.status_code, response.content, 7)


def test_ask_carries_the_approval_id():
    out = classify(denied(f"arc_ask_{ASK_ID}"))
    assert (out.kind, out.approval_id) == ("ask", ASK_ID)


@pytest.mark.parametrize("code,needle", [
    (f"arc_deny_declined_{ASK_ID}", "a human declined"),
    ("arc_deny_protected_namespace", "denied by policy (protected_namespace)"),
    ("arc_deny_no_matching_rule", "denied by policy (no_matching_rule)"),
    ("arc_ask_not_a_ulid", "denied by policy (unspecified)"),  # malformed ask: fail closed
    ("Bad-Code", "denied by policy (unspecified)"),
])
def test_denials_become_error_results(code, needle):
    out = classify(denied(code))
    assert out.kind == "error" and needle in out.message


def test_fail_codes_ask_for_a_later_retry():
    out = classify(denied("arc_fail_timeout"))
    assert out.kind == "fail" and "retry later" in out.message


@pytest.mark.parametrize("code", ["arc_stop_agent", "arc_stop_all"])
def test_stop_codes_raise(code):
    with pytest.raises(StopSignal):
        classify(denied(code))


def test_openshell_prefilter_denial():
    body = {"error": "policy_denied", "detail": "MCP tool call has no matching allow rule", "layer": "l7"}
    out = classify_call(403, json.dumps(body).encode(), 7)
    assert out.kind == "error" and "runtime_policy" in out.message


@pytest.mark.parametrize("status,body", [
    (403, b'{"error":"middleware_failed","detail":"Request could not be processed by configured middleware"}'),
    (503, b""),
    (502, b'{"error":"relay_upstream_unavailable","relay":"fort"}'),
    (200, b'{"jsonrpc":"2.0","id":8,"result":{}}'),  # someone else's answer
    (200, b"not json"),
])
def test_platform_problems_are_transient(status, body):
    with pytest.raises(TransientError):
        classify_call(status, body, 7)


def handshake_error(code: str) -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": 1, "error": {
        "code": -32050, "message": f"Fort Warden: denied ({code})", "data": {"reason_code": code}}}).encode()


@pytest.mark.parametrize("code,exc", [
    ("arc_stop_agent", StopSignal),
    ("arc_fail_policy_unloaded", TransientError),
    ("arc_deny_sandbox_unknown", TransientError),
    ("arc_deny_server_unknown", ConfigError),
])
def test_handshake_denials_follow_enf_024(code, exc):
    with pytest.raises(exc):
        check_handshake(200, handshake_error(code), 1)

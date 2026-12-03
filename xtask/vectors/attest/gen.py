#!/usr/bin/env python3
"""Generates the relay attestation vectors (design/02 §7) independently of the Rust codec.

Writes verify.json and sign.json next to this file; `--check` compares instead of writing and
exits 1 on any difference. Standard library only. JCS here is `json.dumps(sort_keys=True,
separators=(",", ":"))`, which is exact RFC 8785 for ASCII strings and integers of magnitude at
most 2^53. That is all these claims hold, except in the `stamp_id_above_2_53` cases, where the
exact digits are deliberate: RFC 8785 would write that id as a double, so `sign` refuses those
claims and `verify` finds the header not canonical.
The Rust tests (`fort-core` `attest_vector_tests.rs`) run the committed JSON; CI never runs this.
"""

import base64
import hashlib
import hmac
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent

KEYS = {
    "K": bytes(range(32)),  # design/02 §7.3
    "P": bytes([7] * 32),  # the previous key during a rotation
    "Z": bytes([9] * 32),  # a key the relay does not hold
}

# design/02 §7.3, reproduced exactly (checked below).
DESIGN_HEADER = (
    "v1.eyJhaWQiOiIwMUpCOFo1UTNXNFg2WTdaOEE5QkNERUZHSCIsImJoIjoiYWVmMGFjMjNiZGIxY2ZjYzMwOTFkNjEz"
    "MjIxMDg4NTIxMmYyYWUxYjk4MzM3YmQ0NzNmNDExODNjYzEwM2YxMiIsImRpZCI6IjAxSkJBMDAwMDAwMDAwMDAwMDAw"
    "MDAwMEFUIiwiZ2VuIjozLCJraWQiOiJjY2YzZTQwMzRiOTZiN2Q4IiwibSI6IlBPU1QiLCJwIjoiL3Rvb2xzL29wcy9t"
    "Y3AiLCJxIjoiIiwic2lkIjoiNWYwYzJhOWUtNmIxZC00YzNlLTlhN2YtMmQ4ZTFiNGM2YTkwIiwidHMiOjE3OTI2NTYw"
    "MDAsInYiOjEsInZkIjoiYWxsb3cifQ.JAkw4pq_WkRBxbFStwBlDM9a0RAv_GOfcpkYTCdiUJE"
)

BH = "aef0ac23bdb1cfcc3091d6132210885212f2ae1b98337bd473f41183cc103f12"
TS = 1792656000
REQUEST = {"method": "POST", "path": "/tools/ops/mcp", "query": "", "body_sha256": BH}


def kid(key):
    return hashlib.sha256(b"fort/attest-kid/v1" + key).hexdigest()[:16]


def jcs(claims):
    return json.dumps(claims, sort_keys=True, separators=(",", ":")).encode()


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def mac(key, claims_b64):
    return b64(hmac.new(key, b"fort/attest/v1." + claims_b64.encode(), hashlib.sha256).digest())


def header(key, claims_bytes):
    c = b64(claims_bytes)
    return f"v1.{c}.{mac(key, c)}"


def claims(**changes):
    c = {
        "aid": "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH",
        "bh": BH,
        "did": "01JBA0000000000000000000AT",
        "gen": 3,
        "kid": kid(KEYS["K"]),
        "m": "POST",
        "p": "/tools/ops/mcp",
        "q": "",
        "sid": "5f0c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a90",
        "ts": TS,
        "v": 1,
        "vd": "allow",
    }
    c.update(changes)
    return {k: v for k, v in c.items() if v is not None}


def deny(rc, ids, agent=True):
    c = claims(vd="deny", rc=rc, ids=ids)
    if not agent:
        del c["aid"], c["gen"]
    return c


# The deny stamps (ENF-024): name, claims.
STAMPS = [
    ("stamp_single_id", deny("arc_stop_agent", "init-1")),
    ("stamp_batch_ids", deny("arc_fail_policy_unloaded", [1, 2])),
    ("stamp_ids_null", deny("arc_stop_all", None)),
    ("stamp_unknown_sandbox", deny("arc_deny_sandbox_unknown", 7, agent=False)),
]
# `deny(..., None)` drops the claim; a notification-only stamp carries `"ids": null`.
STAMPS[2][1]["ids"] = None

# Claims-shape errors (design/02 §7.1): Malformed in both sign and verify.
SHAPE_ERRORS = [
    ("deny_without_rc", {k: v for k, v in deny("arc_stop_agent", 1).items() if k != "rc"}),
    ("deny_without_ids", {k: v for k, v in deny("arc_stop_agent", 1).items() if k != "ids"}),
    ("allow_with_rc", claims(rc="arc_stop_agent")),
    ("allow_with_ids", claims(ids=1)),
    ("allow_without_agent", {k: v for k, v in claims().items() if k not in ("aid", "gen")}),
    ("unknown_verdict", claims(vd="block")),
]

# A deny stamp whose id is 2^53 + 1. Python writes the exact digits; RFC 8785 would round the id
# to the double 2^53, so `sign` refuses it (Malformed) and `verify` finds it not canonical.
BIG_ID = deny("arc_stop_agent", 2**53 + 1)


def at(seconds, millis=0):
    return (TS + seconds) * 1000 + millis


def verify_cases():
    k = KEYS["K"]
    flipped = ("ae" if BH[:2] != "ae" else "af") + BH[2:]
    base = jcs(claims())
    swapped = header(k, jcs(claims(sid="00000000-0000-4000-8000-000000000000")))
    swapped = swapped.rsplit(".", 1)[0] + "." + DESIGN_HEADER.rsplit(".", 1)[1]
    spaced = json.dumps(claims(), sort_keys=True, separators=(",", ": ")).encode()
    tlh = ["TLH-001"]
    cases = [
        ("design_vector", tlh, DESIGN_HEADER, {}, at(0), "allow"),
        ("edge_past_30s", tlh, DESIGN_HEADER, {}, at(30, 999), "allow"),
        ("edge_future_5s", tlh, DESIGN_HEADER, {}, at(-5), "allow"),
        ("stale_past_31s", tlh, DESIGN_HEADER, {}, at(31), "Stale"),
        ("stale_future_6s", tlh, DESIGN_HEADER, {}, at(-6), "Stale"),
        ("body_tamper", tlh, DESIGN_HEADER, {"body_sha256": flipped}, at(0), "Mismatch"),
        ("path_swap", tlh, DESIGN_HEADER, {"path": "/tools/db/mcp"}, at(0), "Mismatch"),
        ("method_swap", tlh, DESIGN_HEADER, {"method": "GET"}, at(0), "Mismatch"),
        ("query_added", tlh, DESIGN_HEADER, {"query": "a=1"}, at(0), "Mismatch"),
        ("sandbox_swap", tlh, swapped, {}, at(0), "BadMac"),
        ("mac_by_other_key", tlh, header(KEYS["Z"], base), {}, at(0), "BadMac"),
        ("wrong_kid", tlh, header(KEYS["Z"], jcs(claims(kid=kid(KEYS["Z"])))), {}, at(0), "UnknownKey"),
        ("version_2", tlh, "v2" + DESIGN_HEADER[2:], {}, at(0), "Malformed"),
        ("two_parts", tlh, DESIGN_HEADER.rsplit(".", 1)[0], {}, at(0), "Malformed"),
        ("four_parts", tlh, DESIGN_HEADER + ".x", {}, at(0), "Malformed"),
        ("bad_base64", tlh, "v1.!!!." + DESIGN_HEADER.rsplit(".", 1)[1], {}, at(0), "Malformed"),
        ("over_2048_bytes", tlh, "v1." + "A" * 2046, {}, at(0), "Malformed"),
        ("second_header", tlh, DESIGN_HEADER + ", " + DESIGN_HEADER, {}, at(0), "Malformed"),
        ("non_canonical", tlh, header(k, spaced), {}, at(0), "NonCanonical"),
        # Step order: each step-order case would read BadMac if the MAC were checked before step 2.
        ("non_canonical_wrong_key_mac", tlh, header(KEYS["Z"], spaced), {}, at(0), "NonCanonical"),
        ("ask_verdict", ["TLH-001", "ENF-005"], header(k, jcs(claims(vd="ask"))), {}, at(0), "VerdictNotAllow"),
    ]
    out = [case(*c) for c in cases]
    rotated = header(KEYS["P"], jcs(claims(kid=kid(KEYS["P"]))))
    out.append(dict(case("previous_key", tlh, rotated, {}, at(0), "allow"), previous="P"))
    for name, c in STAMPS:
        stamp = {"rc": c["rc"], "ids": c["ids"]}
        out.append(dict(case(name, ["ENF-024"], header(k, jcs(c)), {}, at(0), "handshake_denial"), stamp=stamp))
    for name, c in SHAPE_ERRORS:
        out.append(case(name, ["ENF-024", "ENF-005"], header(k, jcs(c)), {}, at(0), "Malformed"))
    # A shape error under K's kid, MACed by Z: step 2 refuses it before any key is used.
    no_rc = header(KEYS["Z"], jcs(dict(SHAPE_ERRORS)["deny_without_rc"]))
    out.append(case("shape_error_wrong_key_mac", ["TLH-001", "ENF-024"], no_rc, {}, at(0), "Malformed"))
    out.append(case("stamp_id_above_2_53", ["ENF-024"], header(k, jcs(BIG_ID)), {}, at(0), "NonCanonical"))
    return out


def case(name, contracts, hdr, request, now_ms, expect):
    return {
        "name": name,
        "contracts": contracts,
        "header": hdr,
        "request": dict(REQUEST, **request),
        "now_ms": now_ms,
        "expect": expect,
    }


def sign_cases():
    k = KEYS["K"]
    out = [sign_case("design_vector", ["TLH-001"], "K", claims(), {"header": DESIGN_HEADER})]
    for name, c in STAMPS:
        out.append(sign_case(name, ["ENF-024", "ENF-005"], "K", c, {"header": header(k, jcs(c))}))
    for name, c in SHAPE_ERRORS:
        out.append(sign_case(name, ["ENF-024", "ENF-005"], "K", c, {"error": "Malformed"}))
    out.append(sign_case("stamp_id_above_2_53", ["ENF-024"], "K", BIG_ID, {"error": "Malformed"}))
    out.append(sign_case("ask_verdict", ["ENF-005"], "K", claims(vd="ask"), {"error": "VerdictNotAllow"}))
    out.append(sign_case("kid_not_the_key", ["ENF-005"], "P", claims(), {"error": "Malformed"}))
    long_path = claims(p="/tools/ops/" + "a" * 1600)
    assert len(header(k, jcs(long_path))) > 2048
    out.append(sign_case("over_2048_bytes", ["ENF-005"], "K", long_path, {"error": "Malformed"}))
    return out


def sign_case(name, contracts, key, c, expect):
    return {"name": name, "contracts": contracts, "key": key, "claims": c, "expect": expect}


def document(cases):
    """The JSON text: one case per line, so a changed case is a one-line diff."""
    head = {
        "generated_by": "xtask/vectors/attest/gen.py",
        "keys": {name: key.hex() for name, key in KEYS.items()},
    }
    lines = ",\n".join("  " + json.dumps(c) for c in cases)
    return json.dumps(head)[:-1] + ',\n "cases": [\n' + lines + "\n ]\n}\n"


def main():
    assert kid(KEYS["K"]) == "ccf3e4034b96b7d8"
    assert header(KEYS["K"], jcs(claims())) == DESIGN_HEADER, "design/02 §7.3 not reproduced"
    files = {"verify.json": verify_cases(), "sign.json": sign_cases()}
    stale = []
    for name, cases in files.items():
        text = document(cases)
        path = HERE / name
        if "--check" in sys.argv:
            if not path.exists() or path.read_text() != text:
                stale.append(name)
        else:
            path.write_text(text)
    if stale:
        print("stale vectors: " + ", ".join(stale), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

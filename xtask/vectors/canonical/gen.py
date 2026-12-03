#!/usr/bin/env python3
"""Reference for the canonical-call and grant-hash vectors (design/02 §5.5, §13.1).

Independent of the Rust code: a strict JSON parse, RFC 8785 (JCS) and the grant-hash preimage
in the Python standard library. It asserts every hash design/02 §13.1 publishes, then writes
grant_v1.json next to this file; `--check` compares instead and exits 1 on any difference.
The Rust tests (`fort-warden-inspect` `canonical_tests.rs`, run by `cargo xtask vectors`) read
the committed JSON; CI never runs this.
"""

import hashlib
import json
import math
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
MAX_SAFE = 2**53 - 1
SERVER = {"host": "host.openshell.internal", "path": "/tools/ops/mcp", "port": 7450, "scheme": "http"}
AGENT = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH"
GENERATION = 3


class Refused(Exception):
    """A strict-parse refusal, named like the Rust `ParseError` variant."""


# ---- strict parse (design/02 §5.2) ----


def strict_parse(body: bytes):
    if body.startswith(b"\xef\xbb\xbf"):
        raise Refused("Bom")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("Utf8") from None

    def pairs(items):
        keys = [k for k, _ in items]
        if len(set(keys)) != len(keys):
            raise Refused("DuplicateKey")
        return dict(items)

    def number(literal):
        if abs(float(literal)) > MAX_SAFE or not exact_within(literal):
            raise Refused("NumberOutOfRange")
        return float(literal)

    decoder = json.JSONDecoder(object_pairs_hook=pairs, parse_int=number, parse_float=number)
    try:
        value, end = decoder.raw_decode(text.lstrip(" \t\r\n"))
    except json.JSONDecodeError:
        raise Refused("Syntax") from None
    if text.lstrip(" \t\r\n")[end:].strip(" \t\r\n"):
        raise Refused("TrailingData")
    check(value, 1)
    return value


def exact_within(literal):
    """The decimal literal's exact magnitude is at most 2^53 − 1 (not just its rounded double)."""
    from decimal import Decimal

    return abs(Decimal(literal)) <= MAX_SAFE


def check(value, depth):
    if isinstance(value, (list, dict)) and depth > 64:
        raise Refused("DepthExceeded")
    if isinstance(value, str) and any(0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise Refused("LoneSurrogate")
    children = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else []
    for k, v in children:
        if isinstance(k, str):
            check(k, depth)
        check(v, depth + 1)


# ---- RFC 8785 ----


def jcs(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return es_number(float(value))
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
    return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(value[k]) for k in keys) + "}"


def es_number(x: float) -> str:
    """ECMAScript Number.prototype.toString for a finite double."""
    assert math.isfinite(x)
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    mantissa, _, exp = repr(abs(x)).partition("e")
    whole, _, frac = mantissa.partition(".")
    digits = (whole + frac).lstrip("0")
    point = len(whole) + int(exp or 0) - (len(whole + frac) - len((whole + frac).lstrip("0")))
    digits = digits.rstrip("0") or "0"
    k, n = len(digits), point
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        out = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e > 0 else "-") + str(abs(e))
    return sign + out


# ---- canonical call and grant hash (design/02 §5.5) ----


def canonical(body: bytes) -> str:
    params = strict_parse(body)["params"]
    return jcs({"arguments": params.get("arguments", {}), "server": SERVER, "tool": params["name"]})


def grant_hash(agent: str, generation: int, canonical_text: str, tag: bytes = b"fort/grant/v1") -> str:
    pre = tag + b"\x00" + agent.encode() + b"\x00" + generation.to_bytes(8, "big") + canonical_text.encode()
    return hashlib.sha256(pre).hexdigest()


# design/02 §13.1's hashes were computed before the project's rename, with the domain tag
# "arcology/grant/v1"; design/02 §5.5 and MCP-004 say "fort/grant/v1". Each published hash is
# checked under the old tag (which proves the canonical bytes are the design's), and the vectors
# carry the hash under the current tag.
PUBLISHED_TAG = b"arcology/grant/v1"


def call(name, arguments, rpc_id="1"):
    return '{"jsonrpc":"2.0","id":' + rpc_id + ',"method":"tools/call","params":{"name":"' + name + '","arguments":' + arguments + "}}"


V1 = '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"restart_deployment","arguments":{"namespace":"payments","deployment":"api","env":"staging"}}}'

# design/02 §13.1: (id, body, agent, generation, published grant hash under PUBLISHED_TAG).
ACCEPT = [
    ("V1", V1, AGENT, 3, "16c815b1209ea10052195a35696e7b66839aa8883ee49b895d0588f26d8ebca4"),
    ("V2", '{"jsonrpc":"2.0","id":"retry-2","method":"tools/call","params":{"_meta":{"progressToken":"p-99"},"name":"restart_deployment","arguments":{"namespace":"payments","deployment":"api","env":"staging"}}}', AGENT, 3, "16c815b1209ea10052195a35696e7b66839aa8883ee49b895d0588f26d8ebca4"),
    ("V2a", '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"restart_deployment","arguments":{"namespace":"payments","deployment":"api","env":"staging"},"_meta":{"claudecode/toolUseId":"toolu_01ABCDEF","progressToken":7}}}', AGENT, 3, "16c815b1209ea10052195a35696e7b66839aa8883ee49b895d0588f26d8ebca4"),
    ("V3", '{ "params" : { "arguments" : { "env":"staging", "deployment":"api", "namespace":"payments" }, "name":"restart_deployment" }, "method":"tools/call", "id":8, "jsonrpc":"2.0" }', AGENT, 3, "16c815b1209ea10052195a35696e7b66839aa8883ee49b895d0588f26d8ebca4"),
    ("V4", V1, AGENT, 4, "b7fdf40b97e1c0760ee3a74168f3fdb9a6b324cc09a047395c1feb40b39b4523"),
    ("V5", V1, "01JB8Z5Q3W4X6Y7Z8A9BCDEFGJ", 3, "9f30a04e0a8e7b63f6fbe1980180141c38767a352236b1f5651069f655ac0411"),
    ("V6", '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"post_note","arguments":{"text":"café \\u00e9\\n\\t\\u001f","emoji":"\\ud83d\\ude00","€":"euro","😀k":"astral","Ａk":"fullwidth"}}}', AGENT, 3, "6fb7d66facb5370230a61834bc9d40abe19c26b2e99c9c955c11cd3e1f3a84e8"),
    ("V7", call("scale", '{"replicas":1.0,"ratio":1e-7,"neg0":-0,"pi":3.14159,"exp":2.5E3,"small":0.000001,"negf":-2.50}', "2"), AGENT, 3, "f3c486893921ade1897b93e7d52bae2999d1466ebb6cd9e75cd0f153c72698b4"),
    ("V8", call("db.query", '{"sql":"SELECT 1","params":[],"opts":{},"dry":false,"limit":null,"tags":["b","a"]}', "3"), AGENT, 3, "2490f3c0ff57953e82b36b7e69918286c8250a5c14c884b9be988ce599daa15a"),
    ("V9", '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_pods"}}', AGENT, 3, "dd8815cf37968ed7ada37b3cb32c8cb0f241665935369605e163e4a96454dafa"),
    ("V10", call("list_pods", '{"_meta":{"x":1},"ns":"default"}', "5"), AGENT, 3, "03612f2229ddef8a6bb46f6f93de02e2c5df6ef6cc52959ed35911acc8cdc68f"),
    ("V11", call("get_order", '{"order_id":9007199254740991}'), AGENT, 3, "9b59f07b862618af3599ce630bba1604cd7c523db72828352ff9232e8cf70368"),
]

V6_HEX = "7b22617267756d656e7473223a7b22656d6f6a69223a22f09f9880222c2274657874223a22636166c3a920c3a95c6e5c745c7530303166222c22e282ac223a226575726f222c22f09f98806b223a2261737472616c222c22efbca16b223a2266756c6c7769647468227d2c22736572766572223a7b22686f7374223a22686f73742e6f70656e7368656c6c2e696e7465726e616c222c2270617468223a222f746f6f6c732f6f70732f6d6370222c22706f7274223a373435302c22736368656d65223a2268747470227d2c22746f6f6c223a22706f73745f6e6f7465227d"

# design/02 §13.1 rejections at the JSON layer (R7, R8 are `parse_mcp` rules, M03b).
REJECT = [
    ("R1", call("get_order", '{"order_id":9007199254740993}').encode(), "NumberOutOfRange"),
    ("R2", call("x", '{"env":"staging","env":"production"}').encode(), "DuplicateKey"),
    ("R3", call("x", '{"big":1E21}').encode(), "NumberOutOfRange"),
    ("R4", call("x", '{"s":"\\ud800"}').encode(), "LoneSurrogate"),
    ("R5", b"\xef\xbb\xbf" + V1.encode(), "Bom"),
    ("R6", (V1 + "{}").encode(), "TrailingData"),
    ("R9", call("x", '{"deep":' + "[" * 65 + "]" * 65 + "}").encode(), "DepthExceeded"),
]


def vectors():
    accept = []
    for vid, body, agent, gen, published in ACCEPT:
        text = canonical(body.encode())
        old = grant_hash(agent, gen, text, PUBLISHED_TAG)
        assert old == published, f"{vid}: {old} != design/02 §13.1 {published}"
        got = grant_hash(agent, gen, text)
        v = {"id": vid, "body": body, "canonical": text, "grant_hash": got}
        if agent != AGENT:
            v["agent_id"] = agent
        if gen != GENERATION:
            v["generation"] = gen
        if vid == "V6":
            assert text.encode().hex() == V6_HEX, "V6 hex"
            v["canonical_hex"] = V6_HEX
        accept.append(v)
    reject = []
    for rid, body, error in REJECT:
        try:
            strict_parse(body)
            raise AssertionError(f"{rid} accepted")
        except Refused as r:
            assert str(r) == error, f"{rid}: {r} != {error}"
        reject.append({"id": rid, "body_hex": body.hex(), "error": error})
    return accept, reject


def document(accept, reject):
    head = {"generated_by": "xtask/vectors/canonical/gen.py", "common": {"server": SERVER, "agent_id": AGENT, "generation": GENERATION}}
    rows = lambda vs: ",\n".join("  " + json.dumps(v, ensure_ascii=False) for v in vs)
    return json.dumps(head)[:-1] + ',\n "accept": [\n' + rows(accept) + '\n ],\n "reject": [\n' + rows(reject) + "\n ]\n}\n"


def main():
    text = document(*vectors())
    path = HERE / "grant_v1.json"
    if "--check" in sys.argv:
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            print("stale vectors: grant_v1.json", file=sys.stderr)
            sys.exit(1)
    else:
        path.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()

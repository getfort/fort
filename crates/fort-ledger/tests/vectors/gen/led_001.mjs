// Independent generator for the LED-001/LED-008 golden vectors (design/04 §7.1, M06a).
// Node built-ins only: its own sorted-key JCS, `crypto` SHA-256 and RFC 8032 Ed25519. It shares
// no code with the Rust ledger, so the two agreeing byte for byte is the evidence.
//
//   node crates/fort-ledger/tests/vectors/gen/led_001.mjs           # rewrite ../led_001.json
//   node crates/fort-ledger/tests/vectors/gen/led_001.mjs --check   # exit 1 if it differs
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const OUT = new URL("../led_001.json", import.meta.url);
const sha = (...parts) => createHash("sha256").update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest();
const tag = (t) => Buffer.from(`fort/${t}/v1\0`);
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };

// RFC 8785 for the values used here: integers, ASCII strings, booleans, arrays, objects.
function jcs(v) {
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  if (v !== null && typeof v === "object") {
    return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(",")}}`;
  }
  if (typeof v === "number" && !Number.isSafeInteger(v)) throw new Error(`not a safe integer: ${v}`);
  return JSON.stringify(v);
}

const LEDGER_ID = "01JB2K00000000000000000000";
const AGENT = "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C";
const AGENT_STREAM = `agent:${AGENT}`;
const genesis = (stream) => sha(tag("ledger/genesis"), LEDGER_ID, "\0", u32(1), stream).toString("hex");
const entryHash = (core) => sha(tag("ledger/entry"), Buffer.from(core.prev_hash, "hex"), u64(core.seq), jcs(core)).toString("hex");
const sealed = (core) => ({ jcs: jcs(core), hash: entryHash(core) });

const bundle = sha("example-bundle").toString("hex");
const server = { host: "host.openshell.internal", path: "/tools/ops/mcp", port: 7450, scheme: "http" };
const call = { arguments: { namespace: "prod" }, server, tool: "delete_namespace" };
const callHash = sha(tag("call"), jcs(call)).toString("hex");

const e1 = {
  actor: { kind: "system" }, kind: "daemon_start",
  payload: { config_sha256: sha("example-config").toString("hex"), first_start: true, fort_version: "0.1.0", ledger_schema_version: 1, state_schema_version: 1 },
  payload_version: 1, prev_hash: genesis("system"), seq: 1, stream_id: "system", ts: "2026-10-22T09:00:00.000Z", v: 1,
};
const e2 = {
  actor: { agent_id: AGENT, generation: 3, kind: "agent", sandbox_id: "sbx-7f3a" },
  decision: { bundle_hash: bundle, engine_id: "cedar@4.14.0", layer: "fort_gate", reason_code: "arc_deny_no_delete", rule_ids: ["ops.deny-delete"], verdict: "deny" },
  kind: "tool_call_decided",
  payload: {
    batch: false, decision_id: "01JB2K70000000000000000D01", deployment_bundle_hash: bundle, http_method: "POST",
    items: [{ call, call_bytes: Buffer.byteLength(jcs(call)), call_hash: callHash, index: 0, kind: "call", method: "tools/call",
      reason_code: "arc_deny_no_delete", rule_ids: ["ops.deny-delete"], tool: "delete_namespace", verdict: "deny" }],
    latency_us: 840, mcp_revision: "2025-11-25", request_id: "5b0c6c1e-8f0e-4c55-9d1e-2b7f3c9a0d11", sandbox_id: "sbx-7f3a",
    server, transport: "post",
  },
  payload_version: 1, prev_hash: genesis(AGENT_STREAM), seq: 1, stream_id: AGENT_STREAM, ts: "2026-10-22T09:00:05.250Z", v: 1,
};
const e2Tampered = structuredClone(e2);
e2Tampered.decision.verdict = "allow";
const e3 = {
  actor: { kind: "runtime" }, kind: "loss",
  payload: { cause: "openshell_reported", dropped: 12, origin: "supervisor", sandbox_id: "sbx-7f3a", since_unix_ms: 1792659604000, source: "openshell_otlp" },
  payload_version: 1, prev_hash: entryHash(e2), seq: 2, stream_id: AGENT_STREAM, ts: "2026-10-22T09:00:05.300Z", v: 1,
};

// RFC 8032 §7.1 test 1. PKCS#8 wrapping of a raw Ed25519 seed (RFC 8410).
const seed = Buffer.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex");
const priv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
const pub = createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(-32);
const keyId = `ed25519:${sha(pub).subarray(0, 16).toString("hex")}`;

const cp1 = { epoch: 1, head_hash: entryHash(e3), key_id: keyId, ledger_id: LEDGER_ID, seq: 2, stream_id: AGENT_STREAM, ts: "2026-10-22T09:01:05.000Z", v: 1 };
const cpMsg = Buffer.concat([tag("ledger/checkpoint"), Buffer.from(jcs(cp1))]);

const vectors = {
  ledger_id: LEDGER_ID, epoch: 1,
  genesis_system: genesis("system"), genesis_agent: genesis(AGENT_STREAM),
  e1: sealed(e1), e2: sealed(e2), e2_tampered: sealed(e2Tampered), e3: sealed(e3),
  call: { jcs: jcs(call), bytes: Buffer.byteLength(jcs(call)), call_hash: callHash },
  key: { seed: seed.toString("hex"), public: pub.toString("hex"), key_id: keyId },
  cp1: { jcs: jcs(cp1), signature: sign(null, cpMsg, priv).toString("hex"), digest: sha(cpMsg).toString("hex") },
};
const text = `${JSON.stringify(vectors, null, 2)}\n`;

if (process.argv.includes("--check")) {
  if (readFileSync(OUT, "utf8") !== text) { console.error("led_001.json differs from the generator"); process.exit(1); }
} else {
  writeFileSync(OUT, text);
}

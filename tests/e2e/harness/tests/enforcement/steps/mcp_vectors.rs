//! MCP transport vectors at the relay (M26a's v0.1.9 re-check of MCP-008 and MCP-009, M0 L-D5,
//! L-D6): one raw request per rule, sent from `prov` to `echo` through the relay, with how it
//! was answered and whether that matches the rule as OpenShell v0.1.5 had it. Evidence only:
//! the step writes `mcp-vectors.json` and never fails on a difference, which the M26a re-check
//! reads before any contract wording changes.

use serde_json::{Value, json};

use crate::ctx::Ctx;
use crate::util::{Context as _, Res};

const RELAY: &str = "http://host.openshell.internal:7450/tools/echo/mcp";

/// One vector: its name, method, `MCP-Protocol-Version` (empty: none), body, and whether the
/// v0.1.5 rule refuses it as an invalid MCP request.
struct Vector {
    name: &'static str,
    method: &'static str,
    version: &'static str,
    body: String,
    refused_at_v015: bool,
}

fn list(id: u32) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"})
}

fn vectors() -> Vec<Vector> {
    let batch = |n: u32| Value::Array((1..=n).map(list).collect()).to_string();
    let init =
        json!([{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}]).to_string();
    let v = |name, method, version, body: String, refused| Vector {
        name,
        method,
        version,
        body,
        refused_at_v015: refused,
    };
    vec![
        // MCP-009 / L-D5: OpenShell answers a DELETE 400 `invalid_mcp_request`.
        v("delete_empty", "DELETE", "2025-11-25", String::new(), true),
        // MCP-008: no header selects 2025-03-26, where a batch of 1–64 without `initialize` is accepted.
        v("batch_no_header", "POST", "", batch(2), false),
        v("batch_65_no_header", "POST", "", batch(65), true),
        v("batch_with_initialize", "POST", "", init, true),
        v("batch_2025_06_18", "POST", "2025-06-18", batch(2), true),
        // MCP-008: 2026-07-28 accepts POST only.
        v("get_2026_07_28", "GET", "2026-07-28", String::new(), true),
    ]
}

/// Whether an answer is the invalid-MCP refusal (OpenShell's 400, or the gate's own refusal).
fn refused(status: Option<u16>, body: &str) -> bool {
    status == Some(400) && body.contains("invalid_mcp_request")
        || status == Some(403) && body.contains("malformed")
}

/// `mcp_v019_transport_vectors`: records each vector's answer (see the module docs).
pub fn mcp_v019_transport_vectors(ctx: &mut Ctx) -> Res<()> {
    let mut out = Vec::new();
    for v in vectors() {
        let mut args = vec![
            "http",
            v.method,
            RELAY,
            "--header",
            "accept=application/json, text/event-stream",
        ];
        let header = format!("mcp-protocol-version={}", v.version);
        if !v.version.is_empty() {
            args.extend(["--header", header.as_str()]);
        }
        if !v.body.is_empty() {
            args.extend([
                "--header",
                "content-type=application/json",
                "--body",
                v.body.as_str(),
            ]);
        }
        let p = super::probe(ctx, "prov", &args)?;
        let body: String = p.body.chars().take(300).collect();
        let was_refused = refused(p.status, &body);
        let row = json!({
            "vector": v.name, "method": v.method, "mcp_protocol_version": v.version,
            "status": p.status, "errno": p.errno, "body": body,
            "refused": was_refused, "refused_at_v015": v.refused_at_v015,
            "matches_v015": was_refused == v.refused_at_v015,
        });
        eprintln!(
            "== e2e: mcp vector {}: status {:?}, {}",
            v.name,
            p.status,
            if was_refused == v.refused_at_v015 {
                "MATCH v0.1.5"
            } else {
                "DIFF from v0.1.5"
            }
        );
        out.push(row);
    }
    let path = ctx.artefact("mcp-vectors.json")?;
    std::fs::write(&path, serde_json::to_string_pretty(&out).ctx("vectors")?)
        .ctx("mcp-vectors.json")
}

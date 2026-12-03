//! A host-side call to the gate that does not depend on a live sandbox (impl-plan §2c): as root
//! the test reads the gateway's extension-JWT signing key into memory (never printed, logged or
//! written), signs a supervisor token for a sandbox the way its supervisor would, and calls
//! fortd's middleware listener with a `tools/call` evaluation for that sandbox.

use std::net::SocketAddr;

use fort_core::TimestampMs;
use fort_testkit::supervisor::{Evaluation, MockSupervisor, TokenMinter, entry, tool_call};
use serde_json::json;
use zeroize::Zeroizing;

use crate::driver::{ident, now_ms};
use crate::relay_direct::call_body;
use crate::world::world;

const SIGNING: &str = fort_config::keys::GATEWAY_JWT_SIGNING;
const KID: &str = fort_config::keys::GATEWAY_JWT_KID;
const FORTD: &str = "/etc/fort/fortd.toml";
/// The Fort CA: `fort up` signs the gate's `127.0.0.1` leaf (`mcp-gate.pem`) with it.
const FORT_CA: &str = fort_config::keys::CA_CERT;

/// `[gate] listen` in fortd.toml.
fn gate_addr() -> SocketAddr {
    let toml = std::fs::read_to_string(FORTD).unwrap_or_else(|e| panic!("{FORTD}: {e}"));
    let mut in_gate = false;
    for line in toml.lines().map(str::trim) {
        if line.starts_with('[') {
            in_gate = line == "[gate]";
        } else if in_gate && line.starts_with("listen") {
            let addr = line.split('"').nth(1).and_then(|a| a.parse().ok());
            return addr.unwrap_or_else(|| panic!("{FORTD}: [gate] listen is not an address"));
        }
    }
    panic!("{FORTD} has no [gate] listen")
}

/// The installed gateway key. A failed read names the file, never what it holds.
fn minter() -> TokenMinter {
    let pem = Zeroizing::new(std::fs::read(SIGNING).unwrap_or_else(|e| panic!("{SIGNING}: {e}")));
    let kid = std::fs::read_to_string(KID).unwrap_or_else(|e| panic!("{KID}: {e}"));
    TokenMinter::from_pem(kid.trim(), &pem).unwrap_or_else(|e| panic!("{SIGNING}: {e}"))
}

/// The `tools/call` of `echo` on `sec-tools` that `agent`'s supervisor sends, with the entry
/// config of its installed policy (what the gate binds the sandbox to).
pub fn echo_evaluation(agent: &str) -> Evaluation {
    let (aid, generation, sid) = ident(agent);
    let policy = crate::scan::policy_of(&crate::scan::status_of(agent)).expect("the policy");
    let cfg = &policy["networkMiddlewares"]["fort"]["config"];
    let installed_id = cfg["agent_id"].as_str().unwrap_or_default();
    assert!(
        installed_id.eq_ignore_ascii_case(&aid),
        "{agent}: entry agent_id {cfg}"
    );
    let generation = u32::try_from(generation).expect("a u32 generation");
    let installed_gen = cfg["generation"].as_f64();
    assert_eq!(
        installed_gen,
        Some(f64::from(generation)),
        "{agent}: entry generation"
    );
    let hash = cfg["bundle_hash"]
        .as_str()
        .expect("the entry config's bundle_hash");
    let mut e = tool_call(&sid, entry(installed_id, generation, hash));
    e.path = "/tools/sec-tools/mcp".into();
    e.body = call_body("echo", &json!({"text": "gate"}));
    e
}

/// `EvaluateHttpRequest` of `e` with a fresh supervisor token: `(allow, reason_code)`.
pub fn evaluate(e: &Evaluation) -> (bool, String) {
    let (addr, minter) = (gate_addr(), minter());
    let ca = std::fs::read_to_string(FORT_CA).unwrap_or_else(|e| panic!("{FORT_CA}: {e}"));
    let now = TimestampMs::from_millis(i64::try_from(now_ms()).expect("now"));
    world().rt.block_on(async {
        let mut sup = MockSupervisor::connect_ca(addr, &ca, minter)
            .await
            .unwrap_or_else(|err| panic!("the gate at {addr}: {err}"));
        let got = sup.evaluate(e, now).await;
        let out =
            got.unwrap_or_else(|err| panic!("EvaluateHttpRequest: {} {}", err.code, err.message));
        (out.allow, out.reason_code)
    })
}

//! Fixtures, ids and entry readers shared by the OTLP tests.

use std::time::Duration;

use fort_core::ledger::payload::{EntryBody, LossPayload, OcsfPayload};
use fort_core::ledger::{Hash32, SealedEntry, StreamId, StreamRef};
use fort_core::runtime::SandboxName;
use fort_core::{AgentId, SandboxId};
use fort_testkit::otlp::{
    AttrValue, BodySpec, HarnessOpts, OtlpHarness, RecordSpec, RequestSpec, ocsf_body, sorted_json,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Generous; only reached when a test fails.
pub const LONG: Duration = Duration::from_secs(30);

/// A capture's bytes (`c4r`, `d3`, `h2`).
pub fn pb(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/otlp/{name}.pb",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// A decoded spike record (`ocsf/<name>.json`).
pub fn json(name: &str) -> Value {
    let path = format!(
        "{}/tests/fixtures/otlp/ocsf/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Agent `n`'s id.
pub fn agent(n: u8) -> AgentId {
    format!("01JB2K6Y8Q9V3W4X5Y6Z7A8B{n:02}").parse().unwrap()
}

/// Agent `n`'s stream.
pub fn agent_stream(n: u8) -> StreamId {
    StreamRef::Agent(agent(n)).id()
}

pub fn gateway() -> StreamId {
    StreamRef::Gateway.id()
}

/// An index entry: sandbox `id`, named `name`, of agent `n`.
pub fn indexed(id: &str, name: &str, n: u8) -> (SandboxId, SandboxName, AgentId) {
    (
        SandboxId::new(id).unwrap(),
        SandboxName::new(name).unwrap(),
        agent(n),
    )
}

/// A harness with the defaults changed by `f`.
pub async fn harness(f: impl FnOnce(&mut HarnessOpts)) -> OtlpHarness {
    let mut opts = HarnessOpts::default();
    f(&mut opts);
    OtlpHarness::start(opts).await.unwrap()
}

pub fn s(v: &str) -> AttrValue {
    AttrValue::Str(v.into())
}

/// Resource attributes of a supervisor of `sandbox`.
pub fn supervisor(sandbox: &str) -> Vec<(String, AttrValue)> {
    vec![
        ("service.name".into(), s("openshell-supervisor")),
        ("openshell.sandbox.id".into(), s(sandbox)),
    ]
}

/// One gateway-origin request holding a minimal OCSF record per uid.
pub fn records(uids: &[&str]) -> RequestSpec {
    RequestSpec::ocsf(
        vec![],
        uids.iter()
            .map(|u| RecordSpec::ocsf(ocsf_body(u)))
            .collect(),
    )
}

pub fn sha(b: &[u8]) -> Hash32 {
    Hash32::from_bytes(Sha256::digest(b).into())
}

/// The OCSF bodies of a request, in order.
pub fn bodies(spec: &RequestSpec) -> Vec<String> {
    let all = spec
        .resources
        .iter()
        .flat_map(|r| &r.scopes)
        .flat_map(|s| &s.records);
    all.filter(|r| r.event_name.is_empty())
        .filter_map(|r| match &r.body {
            BodySpec::Str(b) => Some(b.clone()),
            _ => None,
        })
        .collect()
}

pub fn ocsf(e: &SealedEntry) -> Option<&OcsfPayload> {
    match &e.core.body {
        EntryBody::Ocsf(p) => Some(p),
        _ => None,
    }
}

pub fn loss(e: &SealedEntry) -> Option<&LossPayload> {
    match &e.core.body {
        EntryBody::Loss(p) => Some(p),
        _ => None,
    }
}

/// The `metadata.uid` of every `ocsf` entry, sorted.
pub fn ocsf_uids(entries: &[SealedEntry]) -> Vec<String> {
    let mut uids: Vec<_> = entries
        .iter()
        .filter_map(ocsf)
        .map(|p| p.metadata_uid.clone())
        .collect();
    uids.sort();
    uids
}

/// The stream and payload of the `ocsf` entry of `uid`.
pub fn by_uid(entries: &[SealedEntry], uid: &str) -> (StreamId, OcsfPayload) {
    let e = entries
        .iter()
        .find(|e| ocsf(e).is_some_and(|p| p.metadata_uid == uid))
        .unwrap();
    (e.core.stream_id.clone(), ocsf(e).unwrap().clone())
}

/// One line per entry: stream, seq, kind and payload without the body.
pub fn snapshot(entries: &[SealedEntry]) -> String {
    let line = |e: &SealedEntry| {
        let mut v = serde_json::to_value(&e.core.body).unwrap();
        v["payload"].as_object_mut().unwrap().remove("body");
        let v = sorted_json(&v);
        format!("{} {} {v}", e.core.stream_id, e.core.seq.get())
    };
    entries.iter().map(line).collect::<Vec<_>>().join("\n")
}

/// The distinct uids of `bodies`, sorted.
pub fn distinct_uids(bodies: &[String]) -> Vec<String> {
    let mut uids: Vec<String> = bodies
        .iter()
        .map(|b| {
            serde_json::from_str::<Value>(b).unwrap()["metadata"]["uid"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    uids.sort();
    uids.dedup();
    uids
}

/// Waits until `cond` holds; fails rather than hangs.
pub async fn until(mut cond: impl FnMut() -> bool) {
    let wait = async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    tokio::time::timeout(LONG, wait).await.unwrap();
}

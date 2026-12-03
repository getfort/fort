//! `summary.provider` (design/04 §3.6, SPA-398): filled from the injected `ProviderHostLookup`
//! for a record routed to an agent that has a `dst_host`, and omitted in every other case.

use std::cell::RefCell;
use std::sync::Mutex;

use fort_core::ledger::I53;
use fort_core::ledger::payload::{OcsfBody, OcsfSummary, Routing};
use fort_core::provider::ProviderName;
use fort_core::runtime::SandboxName;
use fort_core::{AgentId, Generation};

use super::*;

thread_local! {
    static SEEN: RefCell<Option<OcsfSummary>> = const { RefCell::new(None) };
}

/// Keeps the summary the record was built with, then builds it as the real maker does.
fn capture(
    stream: StreamRef,
    ts: TimestampMs,
    p: OcsfPayload,
) -> Result<LedgerRecord, LedgerError> {
    SEEN.with(|s| *s.borrow_mut() = Some(p.summary.clone()));
    make_ocsf(stream, ts, p)
}

fn agent(n: u8) -> AgentId {
    AgentId::parse_upper(&format!("01JB2K00000000000000000{n:03}")).unwrap()
}

fn sid(s: &str) -> SandboxId {
    SandboxId::new(s).unwrap()
}

/// `sb-a` belongs to agent 1, `sb-b` to agent 2; `sb-x` is unknown.
fn index() -> SandboxIndex {
    let ix = SandboxIndex::new();
    let g = Generation::new(1).unwrap();
    ix.insert(sid("sb-a"), SandboxName::new("sba").unwrap(), agent(1), g);
    ix.insert(sid("sb-b"), SandboxName::new("sbb").unwrap(), agent(2), g);
    ix
}

/// Agent 1's provider `openai-main` owns `api.openai.com`; every call is recorded.
#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<(AgentId, String)>>,
}

impl ProviderHostLookup for Fake {
    fn provider_for(&self, a: AgentId, host: &str) -> Option<ProviderName> {
        self.calls.lock().unwrap().push((a, host.to_owned()));
        (a == agent(1) && host == "api.openai.com").then(|| "openai-main".parse().unwrap())
    }
}

fn record(sandbox: &str, host: Option<&str>) -> OcsfRecord {
    let dst = host.map_or(String::new(), |h| {
        format!(r#","dst_endpoint":{{"hostname":"{h}"}}"#)
    });
    OcsfRecord {
        origin: OcsfOrigin::Supervisor,
        sandbox_id: Some(sid(sandbox)),
        sandbox_id_source: Routing::RecordAttribute,
        sandbox_name: None,
        metadata_uid: "u1".to_owned(),
        class_uid: 4002,
        activity_id: 1,
        severity_id: 1,
        time_ms: I53::new(1).unwrap(),
        observed_ms: I53::new(1).unwrap(),
        body: OcsfBody(format!(
            r#"{{"metadata":{{"uid":"u1"}},"class_uid":4002,"activity_id":1,"severity_id":1,"time":1{dst}}}"#
        )),
    }
}

/// The summary `r` is filed with, through `ocsf_record` with `lookup` injected.
fn summary_of(r: OcsfRecord, lookup: Option<&dyn ProviderHostLookup>) -> OcsfSummary {
    let counters = IngestCounters::default();
    let index = index();
    let cx = Ctx {
        index: &index,
        ts: TimestampMs::from_millis(1),
        max_body_bytes: 1 << 20,
        make: capture,
        counters: &counters,
        provider_hosts: lookup,
    };
    ocsf_record(r, Hash32::from_bytes([0; 32]), &cx).unwrap();
    SEEN.with(|s| s.borrow_mut().take()).unwrap()
}

#[test]
fn ingest_summary_provider_hit() {
    // contract: LED-004 — a host in the routed agent's provider set names that provider.
    let fake = Fake::default();
    let s = summary_of(record("sb-a", Some("api.openai.com")), Some(&fake));
    assert_eq!(s.provider.as_deref(), Some("openai-main"));
    assert_eq!(s.dst_host.as_deref(), Some("api.openai.com"));
    let calls = fake.calls.lock().unwrap();
    assert_eq!(*calls, [(agent(1), "api.openai.com".to_owned())]);
}

#[test]
fn ingest_summary_provider_asks_only_for_the_routed_agent() {
    // contract: LED-004 — the lookup is asked about the routed agent, never another's: the
    // same host through agent 2's sandbox gets no provider.
    let fake = Fake::default();
    let s = summary_of(record("sb-b", Some("api.openai.com")), Some(&fake));
    assert_eq!(s.provider, None);
    let calls = fake.calls.lock().unwrap();
    assert_eq!(*calls, [(agent(2), "api.openai.com".to_owned())]);
}

#[test]
fn ingest_summary_provider_miss() {
    // contract: LED-004 — no provider owns the host, there is no host, or the record is on
    // `gateway` (an unknown sandbox): `provider` is omitted, and the last two never ask.
    let fake = Fake::default();
    let unowned = summary_of(record("sb-a", Some("example.org")), Some(&fake));
    assert_eq!(unowned.provider, None);
    let hostless = summary_of(record("sb-a", None), Some(&fake));
    assert_eq!((hostless.dst_host, hostless.provider), (None, None));
    let gateway = summary_of(record("sb-x", Some("api.openai.com")), Some(&fake));
    assert_eq!(gateway.provider, None);
    let calls = fake.calls.lock().unwrap();
    assert_eq!(*calls, [(agent(1), "example.org".to_owned())]);
}

#[test]
fn ingest_summary_provider_no_lookup() {
    // contract: LED-004 — without an injected lookup `provider` stays omitted, as before.
    let s = summary_of(record("sb-a", Some("api.openai.com")), None);
    assert_eq!(s.dst_host.as_deref(), Some("api.openai.com"));
    assert_eq!(s.provider, None);
}

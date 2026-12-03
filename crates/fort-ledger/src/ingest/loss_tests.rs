use fort_core::ledger::StreamRef;
use fort_core::runtime::SandboxName;
use fort_core::{AgentId, Generation};

use super::*;

fn agent() -> AgentId {
    AgentId::parse_upper("01JB2K00000000000000000001").unwrap()
}

fn sid(s: &str) -> SandboxId {
    SandboxId::new(s).unwrap()
}

fn h(n: u8) -> Hash32 {
    Hash32::from_bytes([n; 32])
}

fn rej(at: usize, origin: OcsfOrigin, sb: Option<&str>, cause: LossCause, n: u8) -> Rejected {
    Rejected {
        at,
        origin,
        sandbox_id: sb.map(sid),
        cause,
        sample: h(n),
    }
}

fn index() -> SandboxIndex {
    let ix = SandboxIndex::new();
    let name = SandboxName::new("sba").unwrap();
    ix.insert(sid("sb-a"), name, agent(), Generation::new(1).unwrap());
    ix
}

fn payload(r: &LedgerRecord) -> &LossPayload {
    match r.body() {
        EntryBody::Loss(p) => p,
        other => panic!("not a loss: {other:?}"),
    }
}

#[test]
fn ingest_loss_merge_exact() {
    // contract: LED-004 — every rejected record is counted in exactly one entry, with the
    // group's first sample, placed where its first record was.
    use LossCause::{Malformed, Oversized, UnsupportedScope};
    use OcsfOrigin::{Gateway, Supervisor};
    let a = Some("sb-a");
    let items = [
        rej(1, Supervisor, a, UnsupportedScope, 1),
        rej(2, Supervisor, a, Malformed, 2),
        rej(3, Supervisor, a, UnsupportedScope, 3),
        rej(5, Gateway, None, Oversized, 4),
        rej(6, Supervisor, a, Malformed, 5),
        rej(7, Supervisor, a, UnsupportedScope, 6),
    ];
    let merged = merge(&items);
    let got: Vec<_> = merged
        .iter()
        .map(|m| (m.at, m.cause, m.dropped, m.sample))
        .collect();
    assert_eq!(
        got,
        vec![
            (1, UnsupportedScope, 3, h(1)),
            (2, Malformed, 2, h(2)),
            (5, Oversized, 1, h(4)),
        ]
    );
    let total: u64 = merged.iter().map(|m| m.dropped).sum();
    assert_eq!(total, 6);
    // The same cause in another sandbox, or from another origin, is its own group.
    let split = merge(&[
        rej(0, Supervisor, a, Malformed, 1),
        rej(1, Supervisor, Some("sb-b"), Malformed, 2),
        rej(2, Gateway, a, Malformed, 3),
    ]);
    assert_eq!(split.len(), 3);
    assert!(merge(&[]).is_empty());

    let ix = index();
    let ts = TimestampMs::from_millis(1_792_659_600_000);
    let first = merged_record(&ix, &merged[0], ts).unwrap();
    assert_eq!(*first.stream(), StreamRef::Agent(agent()));
    assert_eq!(*first.actor(), Actor::System {});
    let p = payload(&first);
    assert_eq!(p.source, LossSource::FortIngest);
    assert_eq!(p.cause, UnsupportedScope);
    assert_eq!(p.dropped.get(), 3);
    assert_eq!(p.sample_sha256, Some(h(1)));
    assert_eq!(p.sandbox_id.as_deref(), Some("sb-a"));
    let gw = merged_record(&ix, &merged[2], ts).unwrap();
    assert_eq!(*gw.stream(), StreamRef::Gateway);
}

#[test]
fn ingest_gap_record_exact() {
    // contract: LED-004 — a gap becomes `loss { openshell_otlp, openshell_reported }` with the
    // reported count, on the sandbox's agent stream; a gateway gap goes to `gateway`.
    let ix = index();
    let ts = TimestampMs::from_millis(1_792_659_600_000);
    let a = sid("sb-a");
    let name = "gw".to_owned();
    let gap = Gap {
        origin: OcsfOrigin::Supervisor,
        sandbox_id: Some(&a),
        gateway_name: Some(&name),
        dropped: U53::new(12).unwrap(),
        since_unix_ms: Some(U53::new(1_700_000_000_000).unwrap()),
    };
    let r = gap_record(&ix, &gap, ts).unwrap();
    assert_eq!(*r.stream(), StreamRef::Agent(agent()));
    assert_eq!(*r.actor(), Actor::Runtime {});
    let p = payload(&r);
    assert_eq!(p.source, LossSource::OpenshellOtlp);
    assert_eq!(p.cause, LossCause::OpenshellReported);
    assert_eq!(p.dropped.get(), 12);
    assert_eq!(p.since_unix_ms.map(U53::get), Some(1_700_000_000_000));
    assert_eq!(p.origin, Some(OcsfOrigin::Supervisor));
    assert_eq!(p.gateway_name.as_deref(), Some("gw"));
    assert_eq!(p.sample_sha256, None);
    let gw = Gap {
        origin: OcsfOrigin::Gateway,
        ..gap
    };
    assert_eq!(
        *gap_record(&ix, &gw, ts).unwrap().stream(),
        StreamRef::Gateway
    );
}

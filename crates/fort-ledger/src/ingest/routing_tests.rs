use fort_core::{AgentId, Generation};

use super::*;

fn agent(n: u8) -> AgentId {
    AgentId::parse_upper(&format!("01JB2K00000000000000000{n:03}")).unwrap()
}

fn sid(s: &str) -> SandboxId {
    SandboxId::new(s).unwrap()
}

fn index() -> SandboxIndex {
    let ix = SandboxIndex::new();
    let g = Generation::new(1).unwrap();
    ix.insert(sid("sb-a"), SandboxName::new("sba").unwrap(), agent(1), g);
    ix.insert(sid("sb-b"), SandboxName::new("sbb").unwrap(), agent(2), g);
    ix.end(&sid("sb-b"));
    ix
}

fn to(stream: StreamRef, routing: Routing, unknown: bool) -> Route {
    Route {
        stream,
        routing,
        unknown,
    }
}

#[test]
fn ingest_route_cases() {
    // contract: LED-012 — every case lands on a stream; nothing is dropped for lack of routing.
    let ix = index();
    let (a, b) = (StreamRef::Agent(agent(1)), StreamRef::Agent(agent(2)));
    let known = route(&ix, Some(&sid("sb-a")), None, Routing::RecordAttribute);
    assert_eq!(known, to(a, Routing::RecordAttribute, false));
    // An ended sandbox still routes, with the source kept.
    let ended = route(&ix, Some(&sid("sb-b")), None, Routing::ContainerUid);
    assert_eq!(ended, to(b, Routing::ContainerUid, false));
    // An unknown id whose name is indexed routes by name.
    let x = sid("sb-x");
    let named = route(&ix, Some(&x), Some("sba"), Routing::ResourceAttribute);
    assert_eq!(named, to(a, Routing::SandboxName, false));
    // An unknown id and an unknown (or invalid) name go to gateway as unknown.
    for name in [None, Some("zzz"), Some("Not A Name")] {
        let unknown = route(&ix, Some(&x), name, Routing::RecordAttribute);
        assert_eq!(
            unknown,
            to(StreamRef::Gateway, Routing::UnknownSandbox, true)
        );
    }
    // No sandbox anywhere.
    let none = route(&ix, None, None, Routing::NoSandbox);
    assert_eq!(none, to(StreamRef::Gateway, Routing::NoSandbox, false));
}

#[test]
fn ingest_route_loss_cases() {
    // contract: LED-012 — loss entries: supervisor with a known sandbox → agent; gateway origin
    // or an unknown sandbox → gateway.
    let ix = index();
    let s = Some(&sid("sb-a"));
    assert_eq!(
        route_loss(&ix, OcsfOrigin::Supervisor, s),
        StreamRef::Agent(agent(1))
    );
    assert_eq!(route_loss(&ix, OcsfOrigin::Gateway, s), StreamRef::Gateway);
    let x = Some(&sid("sb-x"));
    assert_eq!(
        route_loss(&ix, OcsfOrigin::Supervisor, x),
        StreamRef::Gateway
    );
    assert_eq!(
        route_loss(&ix, OcsfOrigin::Supervisor, None),
        StreamRef::Gateway
    );
}

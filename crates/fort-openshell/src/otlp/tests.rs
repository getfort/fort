//! `map_request` rule by rule (design/04 §3.6) and the bearer check (LED-007).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use fort_core::SandboxId;
use fort_core::ledger::payload::{LossCause, OcsfOrigin, Routing};
use fort_core::ledger::{Hash32, IngestItem, U53};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value as Av;
use opentelemetry_proto::tonic::common::v1::{AnyValue, InstrumentationScope, KeyValue};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::resource::v1::Resource;
use sha2::{Digest, Sha256};
use tonic::codegen::http::header::AUTHORIZATION;
use tonic::codegen::http::{HeaderMap, HeaderValue};

use super::guard::bearer_ok;
use super::map::{GAP_EVENT, MapLimits, OCSF_SCOPE, map_request};

const LIM: MapLimits = MapLimits {
    max_records: 100,
    max_body_bytes: 4096,
};

fn kv(key: &str, v: Av) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue { value: Some(v) }),
        ..KeyValue::default()
    }
}

fn s(v: &str) -> Av {
    Av::StringValue(v.into())
}

fn body(uid: &str, extra: &str) -> String {
    format!(
        r#"{{"metadata":{{"uid":"{uid}"}},"class_uid":4002,"activity_id":1,"severity_id":1,"time":5{extra}}}"#
    )
}

fn rec(body: Option<Av>, attrs: Vec<KeyValue>) -> LogRecord {
    LogRecord {
        body: body.map(|v| AnyValue { value: Some(v) }),
        attributes: attrs,
        ..LogRecord::default()
    }
}

fn ocsf(b: &str) -> LogRecord {
    rec(Some(s(b)), vec![])
}

fn gap(attrs: Vec<KeyValue>) -> LogRecord {
    LogRecord {
        event_name: GAP_EVENT.into(),
        ..rec(Some(s("OCSF log records dropped before export: 1")), attrs)
    }
}

fn req(
    resource: Vec<KeyValue>,
    scope: Option<&str>,
    records: Vec<LogRecord>,
) -> ExportLogsServiceRequest {
    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: resource,
                ..Resource::default()
            }),
            scope_logs: vec![ScopeLogs {
                scope: scope.map(|n| InstrumentationScope {
                    name: n.into(),
                    ..InstrumentationScope::default()
                }),
                log_records: records,
                ..ScopeLogs::default()
            }],
            ..ResourceLogs::default()
        }],
    }
}

fn map(records: Vec<LogRecord>) -> Vec<IngestItem> {
    map_request(&req(vec![], Some(OCSF_SCOPE), records), LIM).items
}

fn cause(item: &IngestItem) -> Option<LossCause> {
    match item {
        IngestItem::Rejected { cause, .. } => Some(*cause),
        _ => None,
    }
}

fn sha(b: &[u8]) -> Hash32 {
    Hash32::from_bytes(Sha256::digest(b).into())
}

#[test]
fn map_unsupported_scope_per_record() {
    for scope in [None, Some("other")] {
        let r = req(vec![], scope, vec![ocsf(&body("a", "")), ocsf("x")]);
        let items = map_request(&r, LIM).items;
        assert_eq!(items.len(), 2, "one item per record");
        let samples: Vec<_> = items
            .iter()
            .map(|i| match i {
                IngestItem::Rejected {
                    cause: LossCause::UnsupportedScope,
                    sample_sha256,
                    ..
                } => *sample_sha256,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(samples, [sha(body("a", "").as_bytes()), sha(b"x")]);
    }
}

#[test]
fn map_gap_bad_dropped_is_malformed() {
    let since = kv("openshell.ocsf.gap.since_unix_ms", Av::IntValue(9));
    for dropped in [
        None,
        Some(s("12")),
        Some(Av::IntValue(-1)),
        Some(Av::IntValue(1 << 53)),
    ] {
        let mut attrs = vec![since.clone()];
        attrs.extend(dropped.map(|d| kv("openshell.ocsf.gap.dropped", d)));
        assert_eq!(cause(&map(vec![gap(attrs)])[0]), Some(LossCause::Malformed));
    }
    let ok = map(vec![gap(vec![
        kv("openshell.ocsf.gap.dropped", Av::IntValue(12)),
        since,
    ])]);
    assert!(matches!(
        &ok[0],
        IngestItem::Gap { dropped, since_unix_ms: Some(t), .. }
            if *dropped == U53::from(12u32) && t.get() == 9
    ));
}

#[test]
fn map_gap_bad_since_omitted() {
    let dropped = kv("openshell.ocsf.gap.dropped", Av::IntValue(3));
    for since in [None, Some(s("9")), Some(Av::IntValue(-5))] {
        let mut attrs = vec![dropped.clone()];
        attrs.extend(since.map(|v| kv("openshell.ocsf.gap.since_unix_ms", v)));
        assert!(matches!(
            &map(vec![gap(attrs)])[0],
            IngestItem::Gap {
                since_unix_ms: None,
                ..
            }
        ));
    }
}

/// The sandbox id, its source and the name the mapper reads from a record carrying `body`'s
/// container fields and no `openshell.sandbox.id` attribute.
fn by_container(container: &str) -> (Option<String>, Routing, Option<String>) {
    let b = body("u", container);
    let items = map_request(
        &req(vec![], Some(OCSF_SCOPE), vec![rec(Some(s(&b)), vec![])]),
        LIM,
    );
    match &items.items[0] {
        IngestItem::Ocsf(r) => (
            r.sandbox_id.clone().map(|i| i.to_string()),
            r.sandbox_id_source,
            r.sandbox_name.clone(),
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn led_012_routes_by_device_container_uid() {
    // contract: LED-012 (a v0.1.9 record without the attribute keeps its sandbox: OpenShell
    // v0.1.8 moved the container to `device.container`)
    let c = r#","device":{"container":{"uid":"c9","name":"n9"}}"#;
    assert_eq!(
        by_container(c),
        (
            Some("c9".to_owned()),
            Routing::ContainerUid,
            Some("n9".to_owned())
        )
    );
}

#[test]
fn led_012_names_by_device_container_name() {
    // contract: LED-012 (the name alone still routes by the sandbox-name map, design/04 §3.6)
    let c = r#","device":{"container":{"name":"n9"}}"#;
    assert_eq!(
        by_container(c),
        (None, Routing::NoSandbox, Some("n9".to_owned()))
    );
}

#[test]
fn led_012_v015_container_paths_still_route() {
    // contract: LED-012 (a record from before the upgrade, or a fixture, keeps routing)
    let c = r#","container":{"uid":"c1","name":"n1"}"#;
    assert_eq!(
        by_container(c),
        (
            Some("c1".to_owned()),
            Routing::ContainerUid,
            Some("n1".to_owned())
        )
    );
    // Both present: the v0.1.9 path wins.
    let both = r#","device":{"container":{"uid":"c9"}},"container":{"uid":"c1"}"#;
    assert_eq!(by_container(both).0, Some("c9".to_owned()));
}

#[test]
fn map_routing_source_order() {
    let route = |rec_attr: Option<&str>, res_attr: Option<&str>, container: &str| {
        let attrs = rec_attr
            .map(|a| kv("openshell.sandbox.id", s(a)))
            .into_iter()
            .collect();
        let res = res_attr
            .map(|a| kv("openshell.sandbox.id", s(a)))
            .into_iter()
            .collect();
        let b = body("u", container);
        let items = map_request(
            &req(res, Some(OCSF_SCOPE), vec![rec(Some(s(&b)), attrs)]),
            LIM,
        );
        match &items.items[0] {
            IngestItem::Ocsf(r) => (
                r.sandbox_id.clone().map(|i| i.to_string()),
                r.sandbox_id_source,
            ),
            other => panic!("{other:?}"),
        }
    };
    let c = r#","container":{"uid":"c1","name":"n1"}"#;
    let long = "x".repeat(200);
    let want = |id: &str, r| (Some(id.to_owned()), r);
    assert_eq!(
        route(Some("r1"), Some("s1"), c),
        want("r1", Routing::RecordAttribute)
    );
    assert_eq!(
        route(Some(&long), Some("s1"), c),
        want("s1", Routing::ResourceAttribute)
    );
    assert_eq!(
        route(None, Some("bad id"), c),
        want("c1", Routing::ContainerUid)
    );
    assert_eq!(route(None, None, ""), (None, Routing::NoSandbox));
    let supervisor = vec![
        kv("service.name", s("openshell-supervisor")),
        kv("openshell.sandbox.id", s("s1")),
    ];
    let items = map_request(
        &req(supervisor, Some(OCSF_SCOPE), vec![ocsf(&body("u", c))]),
        LIM,
    );
    let IngestItem::Ocsf(r) = &items.items[0] else {
        panic!()
    };
    assert_eq!(r.origin, OcsfOrigin::Supervisor);
    assert_eq!(r.sandbox_name.as_deref(), Some("n1"));
    assert_eq!(r.sandbox_id, Some(SandboxId::new("s1").unwrap()));
}

#[test]
fn map_uid_length_limit() {
    let ok = "u".repeat(128);
    assert!(
        matches!(&map(vec![ocsf(&body(&ok, ""))])[0], IngestItem::Ocsf(r) if r.metadata_uid == ok)
    );
    for bad in ["u".repeat(129), String::new(), "a\\u0001b".into()] {
        assert_eq!(
            cause(&map(vec![ocsf(&body(&bad, ""))])[0]),
            Some(LossCause::Malformed),
            "{bad}"
        );
    }
}

#[test]
fn map_observed_time_fallback() {
    let at = |time: u64, observed: u64| {
        let r = LogRecord {
            time_unix_nano: time,
            observed_time_unix_nano: observed,
            ..ocsf(&body("u", ""))
        };
        match &map(vec![r])[0] {
            IngestItem::Ocsf(r) => r.observed_ms.get(),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(at(2_000_000, 3_999_999), 3);
    assert_eq!(at(2_000_000, 0), 2);
    assert_eq!(at(0, 0), 0);
}

#[test]
fn map_numbers_out_of_range_malformed() {
    let fields = |class: &str, act: &str, sev: &str, time: &str| {
        format!(
            r#"{{"metadata":{{"uid":"u"}},"class_uid":{class},"activity_id":{act},"severity_id":{sev},"time":{time}}}"#
        )
    };
    let bad = [
        fields("4294967296", "1", "1", "1"),
        fields("1", "256", "1", "1"),
        fields("1", "1", "-1", "1"),
        fields("1", "1", "1", "9007199254740992"),
        fields("1", "1", "1", "\"5\""),
        "[1]".into(),
        "not json".into(),
    ];
    for b in &bad {
        assert_eq!(
            cause(&map(vec![ocsf(b)])[0]),
            Some(LossCause::Malformed),
            "{b}"
        );
    }
    let mismatched = [
        kv("ocsf.metadata.uid", s("other")),
        kv("ocsf.class_uid", Av::IntValue(4001)),
        kv("ocsf.class_uid", s("4002")),
    ];
    for a in mismatched {
        let r = rec(Some(s(&body("u", ""))), vec![a]);
        assert_eq!(cause(&map(vec![r])[0]), Some(LossCause::Malformed));
    }
    assert_eq!(
        cause(&map(vec![rec(Some(Av::IntValue(1)), vec![])])[0]),
        Some(LossCause::Malformed)
    );
    assert_eq!(
        cause(&map(vec![rec(None, vec![])])[0]),
        Some(LossCause::Malformed)
    );
    let big = body("u", &format!(r#","pad":"{}""#, "x".repeat(4096)));
    assert_eq!(cause(&map(vec![ocsf(&big)])[0]), Some(LossCause::Oversized));
}

#[test]
fn map_over_limit_keeps_gaps() {
    let lim = MapLimits {
        max_records: 2,
        ..LIM
    };
    let g = gap(vec![kv("openshell.ocsf.gap.dropped", Av::IntValue(7))]);
    let r = req(
        vec![],
        Some(OCSF_SCOPE),
        vec![ocsf(&body("a", "")), g, ocsf("bad")],
    );
    let items = map_request(&r, lim).items;
    assert_eq!(items.len(), 3);
    let first = sha(body("a", "").as_bytes());
    for i in [&items[0], &items[2]] {
        assert!(matches!(
            i,
            IngestItem::Rejected { cause: LossCause::Oversized, sample_sha256, .. } if *sample_sha256 == first
        ));
    }
    assert!(matches!(&items[1], IngestItem::Gap { dropped, .. } if dropped.get() == 7));
    assert!(
        map_request(
            &r,
            MapLimits {
                max_records: 3,
                ..LIM
            }
        )
        .items
        .iter()
        .any(|i| matches!(i, IngestItem::Ocsf(_)))
    );
}

#[test]
fn guard_bearer_ok_cases() {
    // contract: LED-007 (the exact `Bearer ` prefix, one header, the whole token)
    let want: [u8; 32] = Sha256::digest(b"tok").into();
    let check = |values: &[&str]| {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(
                AUTHORIZATION,
                HeaderValue::from_bytes(v.as_bytes()).unwrap(),
            );
        }
        bearer_ok(&h, &want)
    };
    assert!(check(&["Bearer tok"]));
    let cases: [&[&str]; 8] = [
        &[],
        &["Bearer tok", "Bearer tok"],
        &["bearer tok"],
        &["Bearer  tok"],
        &["Bearer tok "],
        &["Bearer to"],
        &["Bearer "],
        &["tok"],
    ];
    for bad in cases {
        assert!(!check(bad), "{bad:?}");
    }
    let mut h = HeaderMap::new();
    h.append(
        AUTHORIZATION,
        HeaderValue::from_bytes(b"Bearer t\xffk").unwrap(),
    );
    assert!(!bearer_ok(&h, &want), "non-ASCII bytes");
    let empty: [u8; 32] = Sha256::digest(b"").into();
    let mut h = HeaderMap::new();
    h.append(AUTHORIZATION, "Bearer ".try_into().unwrap());
    assert!(!bearer_ok(&h, &empty), "an empty token never passes");
}

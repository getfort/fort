//! LED-004's OTLP replay: an OCSF record fortd already holds is sent again to its OTLP receiver
//! (`127.0.0.1:7417`, cleartext HTTP/2 `LogsService`, `fort-openshell/src/otlp/mod.rs`) with the
//! same `metadata.uid`, and must not be stored a second time; the same request with a fresh uid
//! must be (the positive control). The receiver takes the bearer in
//! `/var/lib/fort/keys/otlp.token` (`otlp/guard.rs`: exactly one `authorization: Bearer <token>`),
//! which the test reads as root and never prints. The request is built through fort-testkit's
//! neutral OTLP client, so no OpenShell type is used here (ARC-001).

use std::time::Duration;

use fort_testkit::otlp::{self, RequestSpec};
use serde_json::{Value, json};

use crate::ctx::Ctx;
use crate::ledger::{self, Entry};
use crate::util::{Context as _, Res, ensure, random_hex};

/// fortd's OTLP receiver (gateway.toml `[openshell.gateway.otlp.ocsf] endpoint`).
pub const RECEIVER: &str = "127.0.0.1:7417";
/// Its bearer (fort-config `keys::OTLP_TOKEN`).
pub const TOKEN: &str = "/var/lib/fort/keys/otlp.token";

/// One OCSF log record shaped as M0's captured fixtures are (`spike/fixtures/ocsf/`), which
/// `RequestSpec::from_fixture_json` sends: the body text exactly as given, `ocsf.metadata.uid`
/// and `ocsf.class_uid` equal to the body's (`otlp/map.rs` refuses a mismatch), and the sandbox
/// id on the record and its resource, so it routes by `record_attribute` to the same stream.
pub fn replay_record(body: &str, sandbox: &str) -> Res<Value> {
    let doc: Value = serde_json::from_str(body).ctx("OCSF body")?;
    let uid = doc
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .ctx("metadata.uid")?;
    let class = doc
        .get("class_uid")
        .and_then(Value::as_i64)
        .ctx("class_uid")?;
    Ok(json!({
        "event_name": "",
        "attributes": {"ocsf.metadata.uid": uid, "ocsf.class_uid": class, "openshell.sandbox.id": sandbox},
        "attribute_types": {"ocsf.metadata.uid": "string", "ocsf.class_uid": "int", "openshell.sandbox.id": "string"},
        "resource": {"openshell.sandbox.id": sandbox, "service.name": "openshell-supervisor"},
        "body": body,
    }))
}

/// `body` with its `metadata.uid` replaced (the positive control's fresh record).
pub fn with_uid(body: &str, uid: &str) -> Res<String> {
    let mut doc: Value = serde_json::from_str(body).ctx("OCSF body")?;
    let meta = doc
        .get_mut("metadata")
        .and_then(Value::as_object_mut)
        .ctx("metadata")?;
    meta.insert("uid".to_owned(), json!(uid));
    Ok(doc.to_string())
}

/// A fresh uuid-shaped uid.
fn fresh_uid() -> Res<String> {
    let h = random_hex(16)?;
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

/// Sends one request to the receiver (blocking: the steps are synchronous on a multi-thread
/// runtime). `Ok(Err(code))` when the receiver answered a gRPC status instead of OK.
pub fn export(record: &Value) -> Res<Result<(), String>> {
    let token = std::fs::read_to_string(TOKEN).ctx("the OTLP token")?;
    let auth = vec![format!("Bearer {}", token.trim())];
    let spec = RequestSpec::from_fixture_json(record);
    let addr = RECEIVER.parse().ctx("receiver address")?;
    tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(async {
            let mut client = otlp::connect(addr, &auth, false)
                .await
                .map_err(|s| format!("OTLP connect: {}", s.message()))?;
            Ok(match client.send(&spec).await {
                Ok(sent) if sent.partial_success => Err("partial_success".to_owned()),
                Ok(_) => Ok(()),
                Err(s) => Err(format!("{:?}", s.code())),
            })
        })
    })
}

fn send(record: &Value) -> Res<()> {
    export(record)?.map_err(|code| format!("OTLP export refused: {code}"))
}

/// Whether fortd refuses OCSF ingest now (LED-019: below `ledger.min_free_bytes` the writer
/// refuses it and the receiver answers `UNAVAILABLE`): a fresh-uid copy of `body` is sent; one
/// accepted while the writer is still at the old level lands before any window starts.
pub fn ingest_refused(body: &str, sandbox: &str) -> Res<bool> {
    let record = replay_record(&with_uid(body, &fresh_uid()?)?, sandbox)?;
    Ok(export(&record)? == Err("Unavailable".to_owned()))
}

fn copies(all: &[Entry], stream: &str, uid: &str) -> usize {
    all.iter()
        .filter(|e| e.stream == stream && e.kind == "ocsf" && e.payload["metadata_uid"] == uid)
        .count()
}

/// Replays `original` (an `ocsf` entry of `stream`) and checks one copy remains, and that a
/// fresh uid sent the same way lands once.
pub fn replay_once(ctx: &Ctx, stream: &str, original: &Entry) -> Res<()> {
    let body = original.payload["body"]
        .as_str()
        .ctx("the kept OCSF body")?;
    let sandbox = original.payload["sandbox_id"]
        .as_str()
        .ctx("the record's sandbox id")?;
    let uid = original.payload["metadata_uid"]
        .as_str()
        .ctx("the record's uid")?
        .to_owned();
    send(&replay_record(body, sandbox)?)?;
    let fresh = fresh_uid()?;
    send(&replay_record(&with_uid(body, &fresh)?, sandbox)?)?;
    // The receiver answers OK only after the commit (LED-011); the fresh record is the marker
    // that the replay, sent first, was processed too.
    let all = ledger::wait_for(
        ctx,
        "the fresh replayed record",
        Duration::from_secs(30),
        |all| copies(all, stream, &fresh) == 1,
    )?;
    let n = copies(&all, stream, &uid);
    ensure(
        n == 1,
        format!("the replayed uid is stored {n} times, want 1"),
    )?;
    let routed = all
        .iter()
        .find(|e| e.stream == stream && e.payload["metadata_uid"] == fresh.as_str());
    ensure(
        routed.is_some_and(|e| e.payload["routing"] == "record_attribute"),
        "the fresh record did not route by record attribute",
    )
}

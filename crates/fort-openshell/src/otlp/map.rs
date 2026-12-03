//! OTLP request → neutral [`IngestBatch`], following design/04 §3.6 rule by rule. Pure and
//! infallible: every record becomes exactly one item, in request order, and a bad record becomes
//! a `Rejected` item (recorded as `loss`), never a failed request (LED-011).

use fort_core::ids::SandboxId;
use fort_core::ledger::payload::{LossCause, OcsfBody, OcsfOrigin, Routing};
use fort_core::ledger::{Hash32, I53, IngestBatch, IngestItem, OcsfRecord, U53};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value as Av;
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue};
use opentelemetry_proto::tonic::logs::v1::LogRecord;
use opentelemetry_proto::tonic::resource::v1::Resource;
use prost::Message;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The scope of OpenShell's OCSF records.
pub(crate) const OCSF_SCOPE: &str = "openshell.ocsf";
/// `LogRecord.event_name` of a gap record (M0: L-H2, L-L4).
pub(crate) const GAP_EVENT: &str = "openshell.ocsf.gap";
const GAP_DROPPED: &str = "openshell.ocsf.gap.dropped";
const GAP_SINCE: &str = "openshell.ocsf.gap.since_unix_ms";
const SANDBOX_ID: &str = "openshell.sandbox.id";
const SUPERVISOR: &str = "openshell-supervisor";
/// Longest gateway or sandbox name kept.
const MAX_NAME: usize = 256;
/// Longest `metadata.uid` (D13).
const MAX_UID: usize = 128;

/// The per-request limits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MapLimits {
    /// Records per request; above it OCSF records become `oversized` loss (E3).
    pub(crate) max_records: u32,
    /// The largest OCSF body.
    pub(crate) max_body_bytes: u32,
}

/// What a resource says about its records.
struct ResourceCtx {
    origin: OcsfOrigin,
    sandbox_id: Option<SandboxId>,
    gateway_name: Option<String>,
}

/// Maps `req`. Over `max_records`, gap records are still mapped (OpenShell's own loss counts are
/// never lost) and every other record becomes `Rejected { Oversized }` without its body parsed;
/// their sample is the first such body of the resource, hashed once.
pub(crate) fn map_request(req: &ExportLogsServiceRequest, lim: MapLimits) -> IngestBatch {
    let records = |s: &opentelemetry_proto::tonic::logs::v1::ScopeLogs| s.log_records.len();
    let total: usize = req
        .resource_logs
        .iter()
        .flat_map(|r| &r.scope_logs)
        .map(records)
        .sum();
    let over = u64::try_from(total).unwrap_or(u64::MAX) > u64::from(lim.max_records);
    let mut items = Vec::with_capacity(total);
    for rl in &req.resource_logs {
        let ctx = resource_ctx(rl.resource.as_ref());
        let mut over_sample = None;
        for sl in &rl.scope_logs {
            let ocsf_scope = sl.scope.as_ref().is_some_and(|s| s.name == OCSF_SCOPE);
            for rec in &sl.log_records {
                let item = if ocsf_scope && rec.event_name == GAP_EVENT {
                    gap(&ctx, rec)
                } else if over {
                    let sample = *over_sample.get_or_insert_with(|| sample_of(rec));
                    rejected(&ctx, LossCause::Oversized, sample)
                } else if !ocsf_scope {
                    rejected(&ctx, LossCause::UnsupportedScope, sample_of(rec))
                } else {
                    parse_ocsf(&ctx, rec, lim)
                        .map_or_else(|c| rejected(&ctx, c, sample_of(rec)), IngestItem::Ocsf)
                };
                items.push(item);
            }
        }
    }
    IngestBatch { items }
}

fn resource_ctx(res: Option<&Resource>) -> ResourceCtx {
    let attrs = res.map_or(&[][..], |r| &r.attributes[..]);
    let origin = match str_attr(attrs, "service.name") {
        Some(SUPERVISOR) => OcsfOrigin::Supervisor,
        _ => OcsfOrigin::Gateway,
    };
    ResourceCtx {
        origin,
        sandbox_id: str_attr(attrs, SANDBOX_ID).and_then(|s| SandboxId::new(s).ok()),
        gateway_name: str_attr(attrs, "openshell.gateway.name")
            .filter(|s| s.len() <= MAX_NAME)
            .map(str::to_owned),
    }
}

fn rejected(ctx: &ResourceCtx, cause: LossCause, sample_sha256: Hash32) -> IngestItem {
    IngestItem::Rejected {
        origin: ctx.origin,
        sandbox_id: ctx.sandbox_id.clone(),
        cause,
        sample_sha256,
    }
}

/// A gap record. A missing or invalid `dropped` makes the record itself the one counted loss
/// (`malformed`); an invalid `since_unix_ms` is left out (D14).
fn gap(ctx: &ResourceCtx, rec: &LogRecord) -> IngestItem {
    let count = |key| {
        int_attr(&rec.attributes, key)
            .and_then(|n| u64::try_from(n).ok())
            .and_then(|n| U53::new(n).ok())
    };
    let Some(dropped) = count(GAP_DROPPED) else {
        return rejected(ctx, LossCause::Malformed, sample_of(rec));
    };
    IngestItem::Gap {
        origin: ctx.origin,
        sandbox_id: ctx.sandbox_id.clone(),
        gateway_name: ctx.gateway_name.clone(),
        dropped,
        since_unix_ms: count(GAP_SINCE),
    }
}

/// An OCSF record, or why it is rejected.
fn parse_ocsf(ctx: &ResourceCtx, rec: &LogRecord, lim: MapLimits) -> Result<OcsfRecord, LossCause> {
    use LossCause::Malformed;
    let Some(Av::StringValue(body)) = rec.body.as_ref().and_then(|b| b.value.as_ref()) else {
        return Err(Malformed);
    };
    if u64::try_from(body.len()).unwrap_or(u64::MAX) > u64::from(lim.max_body_bytes) {
        return Err(LossCause::Oversized);
    }
    let v: Value = serde_json::from_str(body).map_err(|_| Malformed)?;
    if !v.is_object() {
        return Err(Malformed);
    }
    let uid = v
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .filter(|u| {
            (1..=MAX_UID).contains(&u.len()) && u.bytes().all(|c| (b' '..=b'~').contains(&c))
        })
        .ok_or(Malformed)?;
    let int = |key: &str| v.get(key).and_then(Value::as_u64);
    let class_uid = int("class_uid")
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(Malformed)?;
    let activity_id = int("activity_id")
        .and_then(|n| u8::try_from(n).ok())
        .ok_or(Malformed)?;
    let severity_id = int("severity_id")
        .and_then(|n| u8::try_from(n).ok())
        .ok_or(Malformed)?;
    let time_ms = v
        .get("time")
        .and_then(Value::as_i64)
        .and_then(|n| I53::new(n).ok())
        .ok_or(Malformed)?;
    cross_check(&rec.attributes, uid, class_uid)?;
    let nanos = match rec.observed_time_unix_nano {
        0 => rec.time_unix_nano,
        n => n,
    };
    let observed_ms = i64::try_from(nanos / 1_000_000)
        .ok()
        .and_then(|n| I53::new(n).ok())
        .ok_or(Malformed)?;
    let (sandbox_id, sandbox_id_source) = sandbox_of(ctx, rec, &v);
    Ok(OcsfRecord {
        origin: ctx.origin,
        sandbox_id,
        sandbox_id_source,
        sandbox_name: container(&v, "name")
            .filter(|s| s.len() <= MAX_NAME)
            .map(str::to_owned),
        metadata_uid: uid.to_owned(),
        class_uid,
        activity_id,
        severity_id,
        time_ms,
        observed_ms,
        body: OcsfBody(body.clone()),
    })
}

/// The attributes `ocsf.metadata.uid` and `ocsf.class_uid`, when present, must equal the body's.
fn cross_check(attrs: &[KeyValue], uid: &str, class_uid: u32) -> Result<(), LossCause> {
    let uid_ok = match attr(attrs, "ocsf.metadata.uid") {
        None => true,
        Some(Av::StringValue(s)) => s == uid,
        Some(_) => false,
    };
    let class_ok = match attr(attrs, "ocsf.class_uid") {
        None => true,
        Some(Av::IntValue(n)) => *n == i64::from(class_uid),
        Some(_) => false,
    };
    if uid_ok && class_ok {
        Ok(())
    } else {
        Err(LossCause::Malformed)
    }
}

/// The body's container field `key`: `device.container.<key>` (OpenShell v0.1.8 on, #5048), else
/// the top-level `container.<key>` of earlier versions.
fn container<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    let at = |p: &str| v.pointer(&format!("{p}/{key}")).and_then(Value::as_str);
    at("/device/container").or_else(|| at("/container"))
}

/// The first source naming a valid sandbox id: record attribute, resource attribute, then the
/// body's container uid (`device.container.uid`, else `container.uid`; `Routing::ContainerUid`
/// covers both); an unreadable id counts as absent (D4).
fn sandbox_of(ctx: &ResourceCtx, rec: &LogRecord, body: &Value) -> (Option<SandboxId>, Routing) {
    let parse = |s: Option<&str>| s.and_then(|s| SandboxId::new(s).ok());
    if let Some(id) = parse(str_attr(&rec.attributes, SANDBOX_ID)) {
        return (Some(id), Routing::RecordAttribute);
    }
    if let Some(id) = ctx.sandbox_id.clone() {
        return (Some(id), Routing::ResourceAttribute);
    }
    match parse(container(body, "uid")) {
        Some(id) => (Some(id), Routing::ContainerUid),
        None => (None, Routing::NoSandbox),
    }
}

/// SHA-256 of a record's body: a string's bytes, any other value's protobuf encoding, or of
/// nothing when there is no body.
pub(crate) fn sample_of(rec: &LogRecord) -> Hash32 {
    let digest = match rec.body.as_ref() {
        Some(AnyValue {
            value: Some(Av::StringValue(s)),
        }) => Sha256::digest(s.as_bytes()),
        Some(other) => Sha256::digest(other.encode_to_vec()),
        None => Sha256::digest([]),
    };
    Hash32::from_bytes(digest.into())
}

/// The first value of `key`.
fn attr<'a>(attrs: &'a [KeyValue], key: &str) -> Option<&'a Av> {
    attrs
        .iter()
        .find(|kv| kv.key == key)
        .and_then(|kv| kv.value.as_ref())
        .and_then(|v| v.value.as_ref())
}

fn str_attr<'a>(attrs: &'a [KeyValue], key: &str) -> Option<&'a str> {
    match attr(attrs, key) {
        Some(Av::StringValue(s)) => Some(s),
        _ => None,
    }
}

fn int_attr(attrs: &[KeyValue], key: &str) -> Option<i64> {
    match attr(attrs, key) {
        Some(Av::IntValue(n)) => Some(*n),
        _ => None,
    }
}

//! The neutral OTLP test client `fort-testkit` wraps: requests described in plain Rust types, or
//! sent as captured protobuf bytes, so no `opentelemetry-proto` type leaves this crate (R22,
//! ARC-001). Only the `testing` feature compiles it.

use std::net::SocketAddr;

use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_client::LogsServiceClient;
use opentelemetry_proto::tonic::common::v1::any_value::Value as Av;
use opentelemetry_proto::tonic::common::v1::{AnyValue, InstrumentationScope, KeyValue};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::resource::v1::Resource;
use prost::Message;
use serde_json::Value;
use tonic::codec::CompressionEncoding;
use tonic::metadata::AsciiMetadataValue;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Status};

use super::map::{GAP_EVENT, OCSF_SCOPE};

/// An attribute value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttrValue {
    /// `string_value`.
    Str(String),
    /// `int_value`.
    Int(i64),
}

/// A log record's body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodySpec {
    /// `string_value`, the form OpenShell sends.
    Str(String),
    /// `int_value`.
    Int(i64),
    /// No body.
    Absent,
}

/// One log record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordSpec {
    /// `event_name` (empty on OCSF records, `openshell.ocsf.gap` on gaps).
    pub event_name: String,
    /// Record attributes, in order.
    pub attrs: Vec<(String, AttrValue)>,
    /// The body.
    pub body: BodySpec,
    /// `time_unix_nano`.
    pub time_unix_nano: u64,
    /// `observed_time_unix_nano`.
    pub observed_time_unix_nano: u64,
}

/// One scope and its records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeSpec {
    /// The scope's name.
    pub name: String,
    /// Its records.
    pub records: Vec<RecordSpec>,
}

/// One resource and its scopes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceSpec {
    /// Resource attributes, in order.
    pub attrs: Vec<(String, AttrValue)>,
    /// Its scopes.
    pub scopes: Vec<ScopeSpec>,
}

/// One `ExportLogsServiceRequest`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestSpec {
    /// Its resources.
    pub resources: Vec<ResourceSpec>,
}

impl RecordSpec {
    /// An OCSF record with a string `body` and no attributes.
    pub fn ocsf(body: impl Into<String>) -> Self {
        Self {
            event_name: String::new(),
            attrs: Vec::new(),
            body: BodySpec::Str(body.into()),
            time_unix_nano: 0,
            observed_time_unix_nano: 0,
        }
    }

    /// A gap record reporting `dropped` records lost since `since_unix_ms`.
    pub fn gap(dropped: i64, since_unix_ms: i64) -> Self {
        Self {
            event_name: GAP_EVENT.to_owned(),
            body: BodySpec::Str(format!("OCSF log records dropped before export: {dropped}")),
            ..Self::ocsf("")
        }
        .attr("openshell.ocsf.gap.dropped", AttrValue::Int(dropped))
        .attr(
            "openshell.ocsf.gap.since_unix_ms",
            AttrValue::Int(since_unix_ms),
        )
    }

    /// Adds an attribute.
    #[must_use]
    pub fn attr(mut self, key: &str, value: AttrValue) -> Self {
        self.attrs.push((key.to_owned(), value));
        self
    }
}

/// A minimal valid OCSF body with `metadata.uid = uid`.
pub fn ocsf_body(uid: &str) -> String {
    format!(
        r#"{{"metadata":{{"uid":"{uid}"}},"class_uid":4002,"activity_id":1,"severity_id":1,"time":1792699887715}}"#
    )
}

impl RequestSpec {
    /// One resource with `resource` attributes and one `openshell.ocsf` scope holding `records`.
    pub fn ocsf(resource: Vec<(String, AttrValue)>, records: Vec<RecordSpec>) -> Self {
        let name = OCSF_SCOPE.to_owned();
        let scopes = vec![ScopeSpec { name, records }];
        Self {
            resources: vec![ResourceSpec {
                attrs: resource,
                scopes,
            }],
        }
    }

    /// The request of one spike fixture record (`{event_name, attributes, attribute_types?,
    /// resource, scope?, body, time_unix_nano?}`). Without `attribute_types`, integers are ints
    /// and everything else a string; an object body is sent as its JSON text.
    pub fn from_fixture_json(v: &Value) -> Self {
        let attrs = |obj: &Value, types: Option<&Value>| -> Vec<(String, AttrValue)> {
            let map = obj.as_object().into_iter().flatten();
            map.map(|(k, val)| {
                let int = types.and_then(|t| t.get(k)).and_then(Value::as_str) == Some("int")
                    || (types.is_none() && val.is_i64());
                let value = match (int, val.as_i64(), val.as_str()) {
                    (true, Some(n), _) => AttrValue::Int(n),
                    (_, _, Some(s)) => AttrValue::Str(s.to_owned()),
                    _ => AttrValue::Str(val.to_string()),
                };
                (k.clone(), value)
            })
            .collect()
        };
        let body = match &v["body"] {
            Value::String(s) => BodySpec::Str(s.clone()),
            Value::Null => BodySpec::Absent,
            other => BodySpec::Str(sorted_json(other).to_string()),
        };
        let record = RecordSpec {
            event_name: v["event_name"].as_str().unwrap_or_default().to_owned(),
            attrs: attrs(&v["attributes"], v.get("attribute_types")),
            body,
            time_unix_nano: v["time_unix_nano"].as_u64().unwrap_or_default(),
            observed_time_unix_nano: 0,
        };
        let scope = v["scope"].as_str().unwrap_or(OCSF_SCOPE).to_owned();
        Self {
            resources: vec![ResourceSpec {
                attrs: attrs(&v["resource"], None),
                scopes: vec![ScopeSpec {
                    name: scope,
                    records: vec![record],
                }],
            }],
        }
    }

    fn to_proto(&self) -> ExportLogsServiceRequest {
        let kvs = |a: &[(String, AttrValue)]| -> Vec<KeyValue> {
            let kv = |(key, v): &(String, AttrValue)| KeyValue {
                key: key.clone(),
                value: Some(AnyValue {
                    value: Some(match v {
                        AttrValue::Str(s) => Av::StringValue(s.clone()),
                        AttrValue::Int(n) => Av::IntValue(*n),
                    }),
                }),
                ..KeyValue::default()
            };
            a.iter().map(kv).collect()
        };
        let record = |r: &RecordSpec| LogRecord {
            event_name: r.event_name.clone(),
            attributes: kvs(&r.attrs),
            body: match &r.body {
                BodySpec::Str(s) => Some(Av::StringValue(s.clone())),
                BodySpec::Int(n) => Some(Av::IntValue(*n)),
                BodySpec::Absent => None,
            }
            .map(|value| AnyValue { value: Some(value) }),
            time_unix_nano: r.time_unix_nano,
            observed_time_unix_nano: r.observed_time_unix_nano,
            ..LogRecord::default()
        };
        let scope = |s: &ScopeSpec| ScopeLogs {
            scope: Some(InstrumentationScope {
                name: s.name.clone(),
                ..InstrumentationScope::default()
            }),
            log_records: s.records.iter().map(record).collect(),
            ..ScopeLogs::default()
        };
        let resource = |r: &ResourceSpec| ResourceLogs {
            resource: Some(Resource {
                attributes: kvs(&r.attrs),
                ..Resource::default()
            }),
            scope_logs: r.scopes.iter().map(scope).collect(),
            ..ResourceLogs::default()
        };
        ExportLogsServiceRequest {
            resource_logs: self.resources.iter().map(resource).collect(),
        }
    }
}

/// `v` with every object's keys in sorted order, whether or not `serde_json`'s `preserve_order`
/// is enabled in this build, so its text is the same in every build.
pub fn sorted_json(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let sorted: std::collections::BTreeMap<_, _> = m.iter().collect();
            Value::Object(
                sorted
                    .into_iter()
                    .map(|(k, v)| (k.clone(), sorted_json(v)))
                    .collect(),
            )
        }
        Value::Array(a) => Value::Array(a.iter().map(sorted_json).collect()),
        other => other.clone(),
    }
}

/// The string bodies of a captured request's non-gap records, in order (for inspection).
pub fn pb_bodies(bytes: &[u8]) -> Result<Vec<String>, Status> {
    let req = decode(bytes)?;
    let records = req.resource_logs.iter().flat_map(|r| &r.scope_logs);
    let records = records
        .flat_map(|s| &s.log_records)
        .filter(|r| r.event_name != GAP_EVENT);
    let body = |r: &LogRecord| match r.body.as_ref().and_then(|b| b.value.as_ref()) {
        Some(Av::StringValue(s)) => Some(s.clone()),
        _ => None,
    };
    Ok(records.filter_map(body).collect())
}

fn decode(bytes: &[u8]) -> Result<ExportLogsServiceRequest, Status> {
    ExportLogsServiceRequest::decode(bytes)
        .map_err(|_| Status::invalid_argument("not an ExportLogsServiceRequest"))
}

/// An acknowledged request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent {
    /// The response carried `partial_success` (never, LED-011).
    pub partial_success: bool,
}

/// An OTLP logs client.
#[derive(Clone, Debug)]
pub struct OtlpClient {
    inner: LogsServiceClient<Channel>,
    auth: Vec<AsciiMetadataValue>,
}

/// Connects to `addr` over cleartext HTTP/2. Each of `auth` is sent as one `authorization`
/// header; `gzip` compresses requests.
pub async fn connect(addr: SocketAddr, auth: &[String], gzip: bool) -> Result<OtlpClient, Status> {
    let auth = auth
        .iter()
        .map(|a| a.parse())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Status::invalid_argument("authorization is not ASCII"))?;
    let channel = Endpoint::from_shared(format!("http://{addr}"))
        .map_err(|e| Status::unavailable(e.to_string()))?
        .connect()
        .await
        .map_err(|e| Status::unavailable(e.to_string()))?;
    let mut inner = LogsServiceClient::new(channel).max_encoding_message_size(usize::MAX);
    if gzip {
        inner = inner.send_compressed(CompressionEncoding::Gzip);
    }
    Ok(OtlpClient { inner, auth })
}

impl OtlpClient {
    /// Sends `spec`.
    pub async fn send(&mut self, spec: &RequestSpec) -> Result<Sent, Status> {
        self.export(spec.to_proto()).await
    }

    /// Sends a captured request exactly as decoded.
    pub async fn send_pb(&mut self, bytes: &[u8]) -> Result<Sent, Status> {
        self.export(decode(bytes)?).await
    }

    async fn export(&mut self, req: ExportLogsServiceRequest) -> Result<Sent, Status> {
        let mut req = Request::new(req);
        for a in &self.auth {
            req.metadata_mut().append("authorization", a.clone());
        }
        let resp = self.inner.export(req).await?.into_inner();
        Ok(Sent {
            partial_success: resp.partial_success.is_some(),
        })
    }
}

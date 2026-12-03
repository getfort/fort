//! `ProviderService` conversions (design/08 §2.3, M10c): a stored row as the API shows it, the
//! proto enums, `google.protobuf.Struct` ↔ JSON, and the `Provider` JSON a request record keeps.
//! No source type holds a secret, so nothing here can return one (API-002).

use fort_core::provider::{CredentialMode, ProviderKind, ProviderParams, ProviderStatus};
use fort_proto::v1::{self as pb, CredentialMode as PbMode, ProviderKind as PbKind};
use fort_store::types::ProviderRow;
use fort_warden_approvals::render::escape_text;
use prost_types::value::Kind;
use serde_json::{Map, Number, Value, json};

use super::common::ts;
use crate::error::ApiError;

/// The Fort-owned recovery a reconfigure that may have half-applied leaves (M10c C5's rotate);
/// the API shows it as OpenShell's `retry`.
pub const RECONFIGURE_INTERRUPTED: &str = "reconfigure_interrupted";

/// The core kind of a proto kind; unspecified or unknown is `None`.
pub fn kind_from(k: i32) -> Option<ProviderKind> {
    Some(match PbKind::try_from(k).ok()? {
        PbKind::Anthropic => ProviderKind::Anthropic,
        PbKind::Openai => ProviderKind::Openai,
        PbKind::OpenaiCompatible => ProviderKind::OpenaiCompatible,
        PbKind::Bedrock => ProviderKind::Bedrock,
        PbKind::Vertex => ProviderKind::Vertex,
        PbKind::AzureOpenai => ProviderKind::AzureOpenai,
        PbKind::Unspecified => return None,
    })
}

fn kind_pb(k: ProviderKind) -> PbKind {
    match k {
        ProviderKind::Anthropic => PbKind::Anthropic,
        ProviderKind::Openai => PbKind::Openai,
        ProviderKind::OpenaiCompatible => PbKind::OpenaiCompatible,
        ProviderKind::Bedrock => PbKind::Bedrock,
        ProviderKind::Vertex => PbKind::Vertex,
        ProviderKind::AzureOpenai => PbKind::AzureOpenai,
    }
}

/// The core mode of a proto mode; unspecified or unknown is `None`.
pub fn mode_from(m: i32) -> Option<CredentialMode> {
    Some(match PbMode::try_from(m).ok()? {
        PbMode::ApiKey => CredentialMode::ApiKey,
        PbMode::None => CredentialMode::None,
        PbMode::AwsAssumeRole => CredentialMode::AwsAssumeRole,
        PbMode::AwsAssumeRoleSourceKeys => CredentialMode::AwsAssumeRoleSourceKeys,
        PbMode::AwsStaticKeys => CredentialMode::AwsStaticKeys,
        PbMode::GcpServiceAccount => CredentialMode::GcpServiceAccount,
        PbMode::Unspecified => return None,
    })
}

fn mode_pb(m: CredentialMode) -> PbMode {
    match m {
        CredentialMode::ApiKey => PbMode::ApiKey,
        CredentialMode::None => PbMode::None,
        CredentialMode::AwsAssumeRole => PbMode::AwsAssumeRole,
        CredentialMode::AwsAssumeRoleSourceKeys => PbMode::AwsAssumeRoleSourceKeys,
        CredentialMode::AwsStaticKeys => PbMode::AwsStaticKeys,
        CredentialMode::GcpServiceAccount => PbMode::GcpServiceAccount,
    }
}

/// `status` and `recovery` as the API shows them; Fort's own interrupted-reconfigure marker is
/// OpenShell's `retry`.
pub fn status_text(s: &ProviderStatus) -> (&'static str, String) {
    match s {
        ProviderStatus::Registering {} => ("registering", String::new()),
        ProviderStatus::Ready {} => ("ready", String::new()),
        ProviderStatus::Degraded { recovery } if recovery == RECONFIGURE_INTERRUPTED => {
            ("degraded", "retry".to_owned())
        }
        ProviderStatus::Degraded { recovery } => ("degraded", escape_text(recovery)),
        ProviderStatus::Orphaned {} => ("orphaned", String::new()),
        ProviderStatus::Deleting {} => ("deleting", String::new()),
    }
}

/// A JSON value as a protobuf `Value`; strings are escaped when `escape` (operator text shown).
fn value_pb(v: Value, escape: bool) -> prost_types::Value {
    let kind = match v {
        Value::Null => Kind::NullValue(0),
        Value::Bool(b) => Kind::BoolValue(b),
        Value::Number(n) => Kind::NumberValue(n.as_f64().unwrap_or_default()),
        Value::String(s) if escape => Kind::StringValue(escape_text(&s)),
        Value::String(s) => Kind::StringValue(s),
        Value::Array(a) => Kind::ListValue(prost_types::ListValue {
            values: a.into_iter().map(|v| value_pb(v, escape)).collect(),
        }),
        Value::Object(m) => Kind::StructValue(struct_of(m, escape)),
    };
    prost_types::Value { kind: Some(kind) }
}

fn struct_of(m: Map<String, Value>, escape: bool) -> prost_types::Struct {
    prost_types::Struct {
        fields: m
            .into_iter()
            .map(|(k, v)| (k, value_pb(v, escape)))
            .collect(),
    }
}

/// A JSON object as a protobuf `Struct`, unescaped (a request's parameters); not an object is
/// `None`.
pub fn json_struct(v: Value) -> Option<prost_types::Struct> {
    match v {
        Value::Object(m) => Some(struct_of(m, false)),
        _ => None,
    }
}

/// A protobuf `Value` as JSON; a number that JSON cannot hold (NaN, infinity) is `null`.
fn value_json(v: &prost_types::Value) -> Value {
    match &v.kind {
        None | Some(Kind::NullValue(_)) => Value::Null,
        Some(Kind::BoolValue(b)) => Value::Bool(*b),
        Some(Kind::NumberValue(n)) => Number::from_f64(*n).map_or(Value::Null, Value::Number),
        Some(Kind::StringValue(s)) => Value::String(s.clone()),
        Some(Kind::ListValue(l)) => Value::Array(l.values.iter().map(value_json).collect()),
        Some(Kind::StructValue(s)) => struct_json(s),
    }
}

/// A protobuf `Struct` as a JSON object.
pub fn struct_json(s: &prost_types::Struct) -> Value {
    Value::Object(
        s.fields
            .iter()
            .map(|(k, v)| (k.clone(), value_json(v)))
            .collect(),
    )
}

/// The non-secret parameters as the API shows them.
pub fn params_struct(p: &ProviderParams) -> Result<prost_types::Struct, ApiError> {
    match serde_json::to_value(p) {
        Ok(Value::Object(m)) => Ok(struct_of(m, true)),
        _ => Err(ApiError::Internal),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// `row` as the API shows it, in project `project`, used by `referenced_by` (`<project>/<agent>`).
pub fn provider(
    row: &ProviderRow,
    project: &str,
    referenced_by: Vec<String>,
) -> Result<pb::Provider, ApiError> {
    let r = &row.record;
    let (status, recovery) = status_text(&r.status);
    let names =
        |v: &[fort_core::policy_ir::EnvName]| v.iter().map(|e| e.as_str().to_owned()).collect();
    Ok(pb::Provider {
        id: r.id.to_string(),
        project: project.to_owned(),
        name: r.name.as_str().to_owned(),
        kind: kind_pb(r.kind).into(),
        mode: mode_pb(r.mode).into(),
        params: Some(params_struct(&r.params)?),
        profile_id: r.profile_id.clone(),
        profile_sha256: hex(&r.profile_sha256),
        template_version: r.template_version,
        credential_env: names(&r.env.credential),
        config_env: names(&r.env.plain),
        status: status.to_owned(),
        recovery,
        credential_expires_at: None,
        referenced_by,
        created_at: Some(ts(row.created_at)),
        created_by: escape_text(row.created_by.as_str()),
        rotated_at: row.rotated_at.map(ts),
        rotated_by: row
            .rotated_by
            .as_ref()
            .map_or_else(String::new, |b| escape_text(b.as_str())),
    })
}

fn stamp(t: Option<&prost_types::Timestamp>) -> Value {
    t.map_or(Value::Null, |t| json!([t.seconds, t.nanos]))
}

/// `p` as a request record keeps it: every field, so a repeat answers exactly this.
pub fn provider_json(p: &pb::Provider) -> Value {
    json!({
        "id": p.id, "project": p.project, "name": p.name, "kind": p.kind, "mode": p.mode,
        "params": p.params.as_ref().map_or(Value::Null, struct_json),
        "profile_id": p.profile_id, "profile_sha256": p.profile_sha256,
        "template_version": p.template_version,
        "credential_env": p.credential_env, "config_env": p.config_env,
        "status": p.status, "recovery": p.recovery,
        "credential_expires_at": stamp(p.credential_expires_at.as_ref()),
        "referenced_by": p.referenced_by,
        "created_at": stamp(p.created_at.as_ref()), "created_by": p.created_by,
        "rotated_at": stamp(p.rotated_at.as_ref()), "rotated_by": p.rotated_by,
    })
}

fn text(v: &Value, k: &str) -> Result<String, ApiError> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(ApiError::Internal)
}

fn int(v: &Value, k: &str) -> Result<i64, ApiError> {
    v.get(k).and_then(Value::as_i64).ok_or(ApiError::Internal)
}

fn texts(v: &Value, k: &str) -> Result<Vec<String>, ApiError> {
    let a = v
        .get(k)
        .and_then(Value::as_array)
        .ok_or(ApiError::Internal)?;
    a.iter()
        .map(|s| s.as_str().map(str::to_owned).ok_or(ApiError::Internal))
        .collect()
}

fn time(v: &Value, key: &str) -> Result<Option<prost_types::Timestamp>, ApiError> {
    match v.get(key) {
        Some(Value::Null) => Ok(None),
        Some(Value::Array(pair)) => match pair.as_slice() {
            [secs, nanos] => Ok(Some(prost_types::Timestamp {
                seconds: secs.as_i64().ok_or(ApiError::Internal)?,
                nanos: nanos
                    .as_i64()
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or(ApiError::Internal)?,
            })),
            _ => Err(ApiError::Internal),
        },
        _ => Err(ApiError::Internal),
    }
}

/// The `Provider` a request record kept ([`provider_json`]); anything else is `INTERNAL`.
pub fn provider_from_json(v: &Value) -> Result<pb::Provider, ApiError> {
    let small = |k| i32::try_from(int(v, k)?).map_err(|_| ApiError::Internal);
    let params = match v.get("params") {
        Some(Value::Object(m)) => Some(struct_of(m.clone(), false)),
        Some(Value::Null) => None,
        _ => return Err(ApiError::Internal),
    };
    Ok(pb::Provider {
        id: text(v, "id")?,
        project: text(v, "project")?,
        name: text(v, "name")?,
        kind: small("kind")?,
        mode: small("mode")?,
        params,
        profile_id: text(v, "profile_id")?,
        profile_sha256: text(v, "profile_sha256")?,
        template_version: u32::try_from(int(v, "template_version")?)
            .map_err(|_| ApiError::Internal)?,
        credential_env: texts(v, "credential_env")?,
        config_env: texts(v, "config_env")?,
        status: text(v, "status")?,
        recovery: text(v, "recovery")?,
        credential_expires_at: time(v, "credential_expires_at")?,
        referenced_by: texts(v, "referenced_by")?,
        created_at: time(v, "created_at")?,
        created_by: text(v, "created_by")?,
        rotated_at: time(v, "rotated_at")?,
        rotated_by: text(v, "rotated_by")?,
    })
}

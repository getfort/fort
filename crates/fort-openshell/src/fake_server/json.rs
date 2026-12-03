//! `ProtoJSON` of vendored OpenShell messages, from the descriptor set: lowerCamelCase,
//! defaults omitted, object keys sorted. What the gateway sends interceptors (secret fields
//! removed, openshell-extension-points §6), and the canonical form the replay digest hashes, so
//! map order never changes a digest (L-G3).

use std::sync::OnceLock;

use prost_reflect::{
    DescriptorPool, DynamicMessage, ExtensionDescriptor, ReflectMessage as _, SerializeOptions,
    Value,
};

fn pool() -> Option<&'static DescriptorPool> {
    static POOL: OnceLock<Option<DescriptorPool>> = OnceLock::new();
    POOL.get_or_init(|| DescriptorPool::decode(crate::pb::DESCRIPTOR).ok())
        .as_ref()
}

/// The message `full_name` encoded in `bytes`, as JSON; secrets removed when `strip`.
pub(crate) fn to_json(full_name: &str, bytes: &[u8], strip: bool) -> Option<serde_json::Value> {
    let pool = pool()?;
    let mut m = DynamicMessage::decode(pool.get_message_by_name(full_name)?, bytes).ok()?;
    if strip {
        let secret = pool.get_extension_by_name("openshell.options.v1.secret");
        strip_secrets(&mut m, secret.as_ref());
    }
    let opts = SerializeOptions::new().skip_default_fields(true);
    m.serialize_with_options(serde_json::value::Serializer, &opts)
        .ok()
}

/// JSON text with every object's keys sorted, whatever `serde_json` features the build
/// unifies (`preserve_order` keeps insertion order, which follows map hashing).
pub(crate) fn canonical(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let body: Vec<String> = entries
                .iter()
                .map(|(k, v)| format!("{}:{}", serde_json::Value::from(k.as_str()), canonical(v)))
                .collect();
            format!("{{{}}}", body.join(","))
        }
        serde_json::Value::Array(items) => {
            let body: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", body.join(","))
        }
        other => other.to_string(),
    }
}

/// What an interceptor receives: secrets removed, as a `Struct`.
pub(crate) fn proto_struct(full_name: &str, bytes: &[u8]) -> prost_types::Struct {
    match to_json(full_name, bytes, true) {
        Some(serde_json::Value::Object(map)) => to_struct(map),
        _ => prost_types::Struct::default(),
    }
}

fn strip_secrets(m: &mut DynamicMessage, secret: Option<&ExtensionDescriptor>) {
    let secret_fields: Vec<_> = m
        .descriptor()
        .fields()
        .filter(|f| {
            secret.is_some_and(|ext| {
                matches!(f.options().get_extension(ext).as_ref(), Value::Bool(true))
            })
        })
        .collect();
    for f in &secret_fields {
        m.clear_field(f);
    }
    for (_, value) in m.fields_mut() {
        strip_value(value, secret);
    }
}

fn strip_value(v: &mut Value, secret: Option<&ExtensionDescriptor>) {
    match v {
        Value::Message(m) => strip_secrets(m, secret),
        Value::List(items) => items.iter_mut().for_each(|i| strip_value(i, secret)),
        Value::Map(map) => map.values_mut().for_each(|i| strip_value(i, secret)),
        _ => {}
    }
}

fn to_struct(map: serde_json::Map<String, serde_json::Value>) -> prost_types::Struct {
    prost_types::Struct {
        fields: map.into_iter().map(|(k, v)| (k, to_value(v))).collect(),
    }
}

fn to_value(v: serde_json::Value) -> prost_types::Value {
    use prost_types::value::Kind;
    let kind = match v {
        serde_json::Value::Null => Kind::NullValue(0),
        serde_json::Value::Bool(b) => Kind::BoolValue(b),
        serde_json::Value::Number(n) => Kind::NumberValue(n.as_f64().unwrap_or_default()),
        serde_json::Value::String(s) => Kind::StringValue(s),
        serde_json::Value::Array(a) => Kind::ListValue(prost_types::ListValue {
            values: a.into_iter().map(to_value).collect(),
        }),
        serde_json::Value::Object(o) => Kind::StructValue(to_struct(o)),
    };
    prost_types::Value { kind: Some(kind) }
}

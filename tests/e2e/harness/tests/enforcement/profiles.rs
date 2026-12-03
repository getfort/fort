//! PRV-007's content check: the served catalogue against the profiles Fort renders for the
//! providers registered so far (design/08 §2.6, template version 1, and the sentinel), field by
//! field. Both sides go through [`normalise`], so proto3's omitted defaults, field spelling and
//! list order never decide the result; only what a profile says does.

use serde_json::{Map, Value, json};

/// The Vertex provider the suite registers (`fixtures::register("vtx")`).
pub const VTX_PROJECT: &str = "fort-e2e";
/// Its one region.
pub const VTX_REGION: &str = "us-east5";

/// What Fort's record of one registered provider fixes in its profile.
#[derive(Debug, Clone)]
pub struct Registered {
    /// The provider's name (`claude`).
    pub name: String,
    /// `anthropic`, `openai` or `vertex`.
    pub kind: String,
    /// Fort's provider id, the profile's `fort.io/provider-id`.
    pub provider_id: String,
}

/// Set by the gateway, not rendered by Fort: `source` (checked on its own), `scope`,
/// `resourceVersion`, and a credential's output-only `tokenGrantOwners`.
const SERVER_SET: [&str; 4] = ["source", "scope", "resourceVersion", "tokenGrantOwners"];

fn camel(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    let mut up = false;
    for c in key.chars() {
        if c == '_' {
            up = true;
        } else if up {
            out.extend(c.to_uppercase());
            up = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn is_default(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

/// `v` in one canonical form: keys in `camelCase`, server-set fields and proto3 defaults
/// (`false`, `0`, `""`, empty lists and maps, which proto JSON omits) dropped, lists sorted.
/// Map keys that are data (annotation names) are kept as they are.
pub fn normalise(v: &Value) -> Value {
    normalise_in(v, false)
}

fn normalise_in(v: &Value, data_keys: bool) -> Value {
    match v {
        Value::Object(o) => {
            // Keys in sorted order, so an item's text (the list sort key below) does not
            // depend on insertion order under serde_json's `preserve_order` (SPA-549).
            let mut out = Vec::new();
            for (k, x) in o {
                if !data_keys && SERVER_SET.contains(&camel(k).as_str()) {
                    continue;
                }
                let key = if data_keys { k.clone() } else { camel(k) };
                let x = normalise_in(x, key == "annotations" && !data_keys);
                if !is_default(&x) {
                    out.push((key, x));
                }
            }
            out.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(out.into_iter().collect::<Map<_, _>>())
        }
        Value::Array(a) => {
            let mut items: Vec<Value> = a.iter().map(|x| normalise_in(x, false)).collect();
            items.sort_by_key(Value::to_string);
            Value::Array(items)
        }
        other => other.clone(),
    }
}

fn endpoint(host: &str, path: &str, access: &str) -> Value {
    json!({"host": host, "port": 443, "path": path, "protocol": "rest",
           "access": format!("NETWORK_ACCESS_PRESET_{access}"),
           "enforcement": "NETWORK_ENFORCEMENT_MODE_ENFORCE"})
}

fn inference(r: &Registered, label: &str, template: &str, credential: &Value) -> Value {
    json!({"id": format!("arc-{}-{}", crate::ctx::PROJECT, r.name),
           "displayName": format!("{label} ({})", r.name),
           "category": "PROVIDER_PROFILE_CATEGORY_INFERENCE", "inferenceCapable": true,
           "annotations": {"fort.io/template": template, "fort.io/provider-id": r.provider_id},
           "credentials": [credential], "binaries": []})
}

fn api_key(description: &str, env: &str, style: &str, header: &str) -> Value {
    json!({"name": "api_key", "description": description, "envVars": [env], "required": true,
           "authStyle": style, "headerName": header, "stablePlaceholder": true})
}

/// The profile Fort renders for `r`, in proto JSON form (design/08 §2.6 templates, version 1).
pub fn expected(r: &Registered) -> Result<Value, String> {
    let p = match r.kind.as_str() {
        "anthropic" => {
            let key = api_key(
                "Anthropic API key",
                "ANTHROPIC_API_KEY",
                "header",
                "x-api-key",
            );
            let mut p = inference(r, "Anthropic", "anthropic@1", &key);
            p["description"] = json!("Anthropic inference API (Fort-managed)");
            p["endpoints"] = json!([endpoint("api.anthropic.com", "", "READ_WRITE")]);
            p
        }
        "openai" => {
            let key = api_key(
                "OpenAI API key",
                "OPENAI_API_KEY",
                "bearer",
                "authorization",
            );
            let mut p = inference(r, "OpenAI", "openai@1", &key);
            p["description"] = json!("OpenAI inference API (Fort-managed)");
            p["endpoints"] = json!([endpoint("api.openai.com", "", "READ_WRITE")]);
            p
        }
        "vertex" => vertex(r),
        other => return Err(format!("no expected profile for kind {other}")),
    };
    Ok(normalise(&p))
}

fn vertex(r: &Registered) -> Value {
    let token = json!({
        "name": "service_account_token",
        "description": "Google Cloud access token minted from service-account JWT material",
        "envVars": ["GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN"], "required": false,
        "authStyle": "bearer", "headerName": "authorization",
        "refresh": {"strategy": "PROVIDER_CREDENTIAL_REFRESH_STRATEGY_GOOGLE_SERVICE_ACCOUNT_JWT",
                    "tokenUrl": "https://oauth2.googleapis.com/token",
                    "scopes": ["https://www.googleapis.com/auth/cloud-platform"],
                    "refreshBefore": "300s", "maxLifetime": "3600s",
                    "material": [{"name": "client_email", "required": true},
                                 {"name": "private_key", "required": true, "secret": true},
                                 {"name": "subject"}]}});
    let mut p = inference(r, "Vertex AI", "vertex@1", &token);
    p["description"] = json!(format!(
        "Vertex AI project {VTX_PROJECT} in {VTX_REGION} (Fort-managed)"
    ));
    let host = format!("{VTX_REGION}-aiplatform.googleapis.com");
    p["endpoints"] = ["v1", "v1beta1"]
        .iter()
        .map(|v| {
            let path = format!("/{v}/projects/{VTX_PROJECT}/locations/{VTX_REGION}/**");
            endpoint(&host, &path, "READ_WRITE")
        })
        .collect();
    p
}

/// The sentinel profile Fort always serves (`fort-openshell` `profiles::sentinel`).
pub fn sentinel() -> Value {
    normalise(&json!({
        "id": "arc-fort-probe-sentinel", "displayName": "Fort placeholder",
        "description": "Keeps the Fort provider catalog non-empty; no credentials (Fort-managed)",
        "category": "PROVIDER_PROFILE_CATEGORY_OTHER", "inferenceCapable": false,
        "annotations": {"fort.io/template": "sentinel@1"},
        "endpoints": [endpoint("sentinel.invalid", "/**", "READ_ONLY")], "binaries": []}))
}

/// Every difference between the served profiles and `want` (each already normalised), by
/// profile id and field; empty when the catalogue is exactly the rendered set.
pub fn differences(served: &[Value], want: &[Value]) -> Vec<String> {
    let id = |p: &Value| p["id"].as_str().unwrap_or_default().to_owned();
    let mut out = Vec::new();
    for w in want {
        let Some(got) = served.iter().find(|s| id(s) == id(w)) else {
            out.push(format!("{} is not served", id(w)));
            continue;
        };
        let got = normalise(got);
        let (Some(g), Some(e)) = (got.as_object(), w.as_object()) else {
            out.push(format!("{} is not an object", id(w)));
            continue;
        };
        let mut keys: Vec<&String> = g.keys().chain(e.keys()).collect();
        keys.sort();
        keys.dedup();
        for k in keys {
            if g.get(k) != e.get(k) {
                out.push(format!(
                    "{}.{k}: served {}, want {}",
                    id(w),
                    g.get(k).unwrap_or(&Value::Null),
                    e.get(k).unwrap_or(&Value::Null)
                ));
            }
        }
    }
    for s in served {
        if !want.iter().any(|w| id(w) == id(s)) {
            out.push(format!("{} is served but not rendered", id(s)));
        }
    }
    out
}

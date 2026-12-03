//! The layer proof in a run's `supervisor_proof` (`images.json`): what `release e2e-result`
//! requires `cargo xtask e2e` to have verified before it accepts a derived supervisor image
//! (module docs of [`super::e2e_result`]; the fields are #407's, the rule is the coordinator's
//! decision on it).

use serde_json::Value;

/// The one file the derived supervisor image's extra layer may hold (the system CA bundle, as a
/// layer lists it).
pub const CA_BUNDLE: &str = "etc/ssl/certs/ca-certificates.crt";

/// The fields of a `supervisor_proof`, no more and no fewer.
const PROOF_KEYS: [&str; 6] = [
    "derived",
    "image",
    "base_layers",
    "derived_layers",
    "extra_layer",
    "extra_layer_files",
];

/// What is wrong with a `supervisor_proof`: the fields it must have, that the derived image is the
/// base's layers plus one, and that the extra layer holds only the CA bundle file.
pub fn layer_proof_problems(rec: &Value) -> Vec<&'static str> {
    let mut out = Vec::new();
    let field = |k: &str| rec.get(k).and_then(Value::as_str);
    let keys_ok = rec.as_object().is_some_and(|o| {
        o.len() == PROOF_KEYS.len() && PROOF_KEYS.iter().all(|k| o.contains_key(*k))
    });
    if !keys_ok {
        out.push(
            "supervisor_proof must be exactly derived, image, base_layers, derived_layers, extra_layer and extra_layer_files",
        );
    }
    let layers = |k: &str| rec.get(k).and_then(Value::as_u64);
    if !matches!((layers("base_layers"), layers("derived_layers")), (Some(b), Some(d)) if b >= 1 && d == b + 1)
    {
        out.push("derived_layers must be base_layers + 1 (the base's layers plus exactly one)");
    }
    if !field("extra_layer").is_some_and(is_digest) {
        out.push("extra_layer is not a sha256 digest");
    }
    let files: Vec<&str> = rec
        .get("extra_layer_files")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if files != [CA_BUNDLE] || rec["extra_layer_files"].as_array().map(Vec::len) != Some(1) {
        out.push("the extra layer must hold only the system CA bundle file");
    }
    out
}

/// `sha256:` and 64 lowercase hex digits.
pub fn is_digest(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

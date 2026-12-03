//! SPA-346: `RegisterProvider` refuses a reserved `key_env` or `base_url_env` (design/01
//! §2.4.3), and `fort-core`'s reserved list stays exactly the policy compiler's.

use std::collections::BTreeSet;

use fort_core::policy_ir::env::{PROXY_NAMES, RESERVED_NAMES, RESERVED_PREFIXES};
use fort_proto::v1::{CredentialMode as PbMode, ProviderKind as PbKind, SecretField};
use serde_json::Value;
use tonic::Code;

use super::*;
use crate::error::tests::detail_of;

/// openai-compatible at https with `key_env` and `base_url_env`.
fn named(key_env: &str, base_url_env: &str) -> Value {
    let mut p = compat("https://llm.example.com/v1", &["192.168.1.0/24"]);
    p["key_env"] = key_env.into();
    p["base_url_env"] = base_url_env.into();
    p
}

async fn try_register(f: &Fx, name: &str, p: Value) -> Result<(), tonic::Status> {
    let h = header(name, PbKind::OpenaiCompatible, PbMode::ApiKey, p, &rid());
    register(&f.w, &[head(h), part(SecretField::ApiKey, b"k")])
        .await
        .map(|_| ())
}

#[tokio::test]
async fn prv_reserved_env_refused_at_registration() {
    let f = fx().await;
    for reserved in ["LD_PRELOAD", "FORT_X", "https_proxy", "SSL_CERT_FILE"] {
        for (p, field) in [
            (named(reserved, "OPENAI_BASE_URL"), "header.params.key_env"),
            (
                named("OPENAI_API_KEY", reserved),
                "header.params.base_url_env",
            ),
        ] {
            let s = try_register(&f, "compat", p).await.unwrap_err();
            assert_eq!(s.code(), Code::InvalidArgument, "{reserved}: {s:?}");
            let d = detail_of(&s);
            assert_eq!(d.field_violations[0].field, field, "{reserved}");
            assert!(!d.field_violations[0].description.contains(reserved));
        }
    }
    // The defaults pass every check, the address check included.
    let ip = "192.168.1.9".parse().unwrap();
    f.w.dns
        .0
        .lock()
        .unwrap()
        .insert("llm.example.com".into(), vec![ip]);
    let ok = named("OPENAI_API_KEY", "OPENAI_BASE_URL");
    try_register(&f, "compat", ok).await.unwrap();
}

/// The string literals of `const <name>: &[&str] = &[ … ];` in `source`; `None` when absent.
fn literals(source: &str, name: &str) -> Option<BTreeSet<String>> {
    let start = source.find(&format!("const {name}: &[&str] = &["))?;
    let body = &source[start..];
    let body = &body[body.find("= &[")? + 4..body.find("];")?];
    let found: BTreeSet<String> = body
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect();
    (!found.is_empty()).then_some(found)
}

#[test]
fn reserved_env_equals_policy_compiler_list() {
    // Coordinator decision on #232 (Q2 b): the two lists stay exactly equal, both ways.
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fort-warden-policy/src/checks/env.rs"
    );
    let source = std::fs::read_to_string(path).unwrap();
    for (name, core) in [
        ("RESERVED_PREFIXES", RESERVED_PREFIXES),
        ("PROXY_NAMES", PROXY_NAMES),
        ("RESERVED_NAMES", RESERVED_NAMES),
    ] {
        let policy =
            literals(&source, name).unwrap_or_else(|| panic!("{name} not found in {path}"));
        let core: BTreeSet<String> = core.iter().map(|s| (*s).to_owned()).collect();
        let only_policy: Vec<_> = policy.difference(&core).collect();
        let only_core: Vec<_> = core.difference(&policy).collect();
        assert!(
            only_policy.is_empty() && only_core.is_empty(),
            "{name}: only in the policy compiler {only_policy:?}, only in fort-core {only_core:?}"
        );
    }
}

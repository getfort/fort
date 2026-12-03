//! A project name ends with a letter or digit, never a hyphen (design/01 §2.4, R12): OpenShell
//! rejects such a workspace name, so the compiler refuses it instead of letting an apply pass
//! and the sandbox fail later (SPA-321).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use fort_core::provider::ProviderKind;
use fort_warden_policy::{BundleSource, CompileEnv, ReferenceEngine, compile};

fn env() -> CompileEnv {
    CompileEnv {
        engine: Arc::new(ReferenceEngine),
        provider_hosts: vec![(
            ProviderKind::Anthropic,
            "api.anthropic.com".parse().unwrap(),
        )],
        provider_env_names: BTreeSet::from(["ANTHROPIC_API_KEY".parse().unwrap()]),
        server: None,
        allow_reserved_projects: false,
    }
}

/// A bundle of one empty project called `name` (its directory and its `name:` agree).
fn bundle(tag: &str, name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("project_name_{tag}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("projects").join(name)).unwrap();
    fs::write(dir.join("fort.yaml"), "kind: Bundle\nschema_version: 1\n").unwrap();
    fs::write(
        dir.join("projects").join(name).join("project.yaml"),
        format!("kind: Project\nname: {name}\n"),
    )
    .unwrap();
    dir
}

#[test]
fn project_name_refuses_a_trailing_hyphen() {
    // Names that are fine compile; one that ends in a hyphen gets a diagnostic and no IR.
    for (tag, name) in [("plain", "sre"), ("inner", "a-b"), ("digit", "a-1")] {
        let ok = compile(&BundleSource::Dir(bundle(tag, name)), &env());
        assert!(ok.is_ok(), "{name}: {:?}", ok.err());
    }
    for (tag, name) in [("trail", "sre-"), ("one", "a-"), ("two", "ab--")] {
        let refused = compile(&BundleSource::Dir(bundle(tag, name)), &env());
        let diags = refused.err().unwrap_or_else(|| panic!("{name} compiled"));
        assert!(
            diags.iter().any(|d| d.message.contains("must match")),
            "{name}: {diags:?}"
        );
    }
}

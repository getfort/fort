//! The SRE example's onboarding order on a fresh installation, with provider-aware validation
//! (SPA-494): the project first, then the README's provider, then the secret, then the example
//! with its CI overlay.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use fort_core::policy_ir::{EnvName, ProjectName};
use fort_core::provider::ProviderName;
use fort_proto::v1::{
    CredentialMode as PbMode, ProviderKind as PbKind, SecretField, ValidateBundleRequest,
    ValidateBundleResponse,
};
use serde_json::json;
use tonic::Code;

use super::apply_env::server_env;
use super::project_create_tests::{create, ensure, project};
use super::provider::tests::{Fx, fx_with};
use super::provider::tests::{MARKER, head, header, part, register, rid};
use super::test_world::{Files, source};

const VALIDATE: &str = "/fort.v1.PolicyService/ValidateBundle";

fn example() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/sre")
}

/// Every file under `dir` into `out`, keyed by its path relative to `root`.
fn collect(root: &Path, dir: &Path, out: &mut Files) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(root, &path, out);
        } else {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            // The key must be `'static`; a test may leak a few short strings.
            let key: &'static str = Box::leak(rel.into_boxed_str());
            out.insert(key, std::fs::read_to_string(&path).unwrap());
        }
    }
}

/// `examples/sre/policy` with every file of `ci/policy` replacing the one at the same relative
/// path, as `demo.sh --ci` applies it (design/14 §3.4, R82).
fn overlaid() -> Files {
    let mut files = Files::new();
    for root in ["policy", "ci/policy"] {
        let root = example().join(root);
        collect(&root, &root, &mut files);
    }
    files
}

/// The provider the README documents: the fake LLM as an `openai-compatible` provider that
/// supplies both Anthropic variables (the flags of `fort provider add`).
fn documented_provider() -> Vec<fort_proto::v1::RegisterProviderRequest> {
    let params = json!({
        "kind": "openai-compatible",
        "base_url": "http://10.77.0.10:8090",
        "auth": {"type": "bearer"},
        "key_env": "ANTHROPIC_API_KEY",
        "base_url_env": "ANTHROPIC_BASE_URL",
        "allowed_ips": ["10.77.0.10/32"],
    });
    let h = header(
        "fake-anthropic",
        PbKind::OpenaiCompatible,
        PbMode::ApiKey,
        params,
        &rid(),
    );
    vec![head(h), part(SecretField::ApiKey, MARKER.as_bytes())]
}

/// Secret `name` of project `sre`, as `fort tool secret set` leaves it.
async fn put_secret(f: &Fx, name: &str) {
    use fort_store::repos::ToolSecretRepo;
    let p = project(&f.w, "sre").await.unwrap().id;
    let blob = fort_store::types::SealedBlob {
        nonce: vec![1; 12],
        ciphertext: vec![1; 32],
        kek_id: "kek1".to_owned(),
    };
    let (by, kind) = (
        fort_core::ActorRef::system(),
        fort_core::toolhost::SecretKind::Opaque,
    );
    let draft = super::test_world::system_draft(super::project_tests::NOW);
    f.w.store
        .put_sealed(&p, &name.parse().unwrap(), kind, &blob, 1, &by, draft, None)
        .await
        .unwrap();
}

async fn validate(f: &Fx, files: &Files) -> ValidateBundleResponse {
    let req = ValidateBundleRequest {
        project: String::new(),
        bundle: source(files),
    };
    f.w.unary(VALIDATE, &req).await.unwrap()
}

// contract: PRV-006, SRE-007
#[tokio::test]
async fn sre_007_onboarding_from_no_project_ends_with_a_clean_overlay() {
    // A fresh installation: no project at all.
    let f = fx_with(&[]).await;
    let w = &f.w;
    // (1) The provider cannot be registered before the project exists.
    let early = register(w, &documented_provider()).await.unwrap_err();
    assert_eq!(early.code(), Code::NotFound, "{early:?}");
    // (2) `fort project create sre --wait`: created pending; the reconciler then makes the
    // workspace and marks it ready (the test does the same, as `project_create_tests` does).
    create(w, "sre", &rid()).await.unwrap();
    ensure(w, "sre").await;
    // (3) `fort provider add openai-compatible --name fake-anthropic ...`.
    register(w, &documented_provider()).await.unwrap();
    // (4) `fort tool secret set sre/ops-fake-token`: the overlay's tool server needs it, so the
    // validation below can only fail on the provider's environment.
    put_secret(&f, "ops-fake-token").await;

    // The provider supplies exactly the two Anthropic variables.
    let s = w.deps.services_handle().unwrap().0;
    let names = ["sre"].iter().map(|n| n.parse().unwrap()).collect();
    let env = server_env(&s, None, &names).await.unwrap();
    let registered = env.server.unwrap().registered_provider_env;
    let project: ProjectName = "sre".parse().unwrap();
    let provider: ProviderName = "fake-anthropic".parse().unwrap();
    let got = &registered[&project][&provider];
    let want: BTreeSet<EnvName> = ["ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"]
        .iter()
        .map(|n| EnvName::new(*n).unwrap())
        .collect();
    assert_eq!(got, &want);

    // The example with its CI overlay validates, provider-aware, with no diagnostic at all.
    let v = validate(&f, &overlaid()).await;
    let codes: Vec<_> = v.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert!(v.ok && codes.is_empty(), "{codes:?} {:?}", v.diagnostics);
}

//! `ProviderService` (M10c) over the M08h test world: `FakeStore`, `FakeRuntime`, a test
//! template set, and caller 1 holding every permission. Register's tests are in
//! `provider_register_tests.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_core::OrgId;
use fort_core::policy_ir::{EnvName, HostPattern};
use fort_core::provider::{
    ProfileError, ProviderKind, ProviderParams, ProviderProfiles, ProviderRecord, RenderedProfile,
};
use fort_core::runtime::{OpId, ProjectRuntimeSpec, Runtime as _};
use fort_core::toolhost::HostOrNet;
use fort_proto::v1::{
    CredentialMode as PbMode, DeleteProviderRequest, GetProviderRequest, GetProviderResponse,
    ListProvidersRequest, ListProvidersResponse, ProviderKind as PbKind, RegisterHeader,
    RegisterProviderRequest, RegisterProviderResponse, RotateHeader, RotateProviderRequest,
    SecretField, SecretPart, register_provider_request, rotate_provider_request,
};
use fort_store::repos::ProjectRepo;
use fort_testkit::ledger::FakeLedger;
use fort_testkit::repos::FakeStore;
use prost::Message;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tonic::{Code, Status};
use tower::ServiceExt as _;

use super::super::apply_tests::{apply, grant_all, services};
use super::super::provider_catalog::Catalog;
use super::super::test_world::{World, messages, projects, world, world_build};
use super::{LintState, ProviderApi};
use crate::authz::layer_tests::{frame, raw};
use crate::convert::provider::json_struct;
use crate::error::tests::detail_of;
use crate::router;

#[path = "provider_apply_tests.rs"]
mod apply_race;
#[path = "provider_delete_tests.rs"]
mod delete;
#[path = "provider_env_tests.rs"]
mod env_names;
#[path = "provider_intent_tests.rs"]
mod intent;
#[path = "provider_recovery_tests.rs"]
mod recovery;
#[path = "provider_refresh_wait_tests.rs"]
mod refresh_wait;
#[path = "provider_register_tests.rs"]
mod register;
#[path = "provider_register_replay_tests.rs"]
mod register_replay;
#[path = "provider_rotate_tests.rs"]
mod rotate;
#[path = "provider_stranded_tests.rs"]
mod stranded;
#[path = "provider_upkeep_tests.rs"]
mod upkeep;

pub const REGISTER: &str = "/fort.v1.ProviderService/RegisterProvider";
const ROTATE: &str = "/fort.v1.ProviderService/RotateProvider";
const LIST: &str = "/fort.v1.ProviderService/ListProviders";
const GET: &str = "/fort.v1.ProviderService/GetProvider";
const DELETE: &str = "/fort.v1.ProviderService/DeleteProvider";

/// A 40-character secret no stored or logged text may contain.
pub const MARKER: &str = "fort-marker-0123456789abcdefghijklmnopqr";

/// Renders the record into a deterministic profile, leaving out the refresh identity as the
/// shipped templates do; endpoints as `Templates` extracts them.
pub struct Profiles;

impl ProviderProfiles for Profiles {
    fn render(&self, p: &ProviderRecord) -> Result<RenderedProfile, ProfileError> {
        // As the shipped renderer: a loopback host or allowed range is refused outright.
        if let ProviderParams::OpenaiCompatible {
            base_url,
            allowed_ips,
            ..
        } = &p.params
        {
            let loopback = base_url.as_str().contains("://127.")
                || allowed_ips.iter().any(|n| n.addr().is_loopback());
            if loopback {
                return Err(ProfileError::InvalidParams("loopback".to_owned()));
            }
        }
        let params = match &p.params {
            ProviderParams::Bedrock { regions, .. } => format!("{regions:?}"),
            ProviderParams::Vertex {
                project_id,
                regions,
                ..
            } => format!("{project_id} {regions:?}"),
            other => serde_json::to_string(other).unwrap(),
        };
        let yaml = format!(
            "id: {}\nkind: {:?}\nparams: {params}\n",
            p.profile_id, p.kind
        );
        Ok(RenderedProfile {
            id: p.profile_id.clone(),
            sha256: Sha256::digest(yaml.as_bytes()).into(),
            yaml,
        })
    }

    fn endpoints(&self, p: &ProviderRecord) -> Vec<HostOrNet> {
        let host = |h: &str| match h.parse() {
            Ok(ip) => HostOrNet::Ip(ip),
            Err(_) => HostOrNet::Host(HostPattern::new(h).unwrap()),
        };
        match &p.params {
            ProviderParams::OpenaiCompatible {
                base_url,
                allowed_ips,
                ..
            } => {
                let rest = base_url.as_str().split("://").nth(1).unwrap();
                let authority = rest.split('/').next().unwrap();
                let h = authority.split(':').next().unwrap();
                let mut out = vec![host(h)];
                out.extend(allowed_ips.iter().map(|n| HostOrNet::Net(*n)));
                out
            }
            ProviderParams::Anthropic { .. } => vec![host("api.anthropic.com")],
            _ => Vec::new(),
        }
    }

    fn shipped_hosts(&self) -> Vec<(ProviderKind, HostPattern)> {
        vec![(
            ProviderKind::Anthropic,
            HostPattern::new("api.anthropic.com").unwrap(),
        )]
    }

    fn shipped_env_names(&self) -> BTreeSet<EnvName> {
        ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENAI_BASE_URL"]
            .into_iter()
            .map(|n| EnvName::new(n).unwrap())
            .collect()
    }
}

/// The world with a wired `ProviderApi`, projects `sre` and `fort` with their workspaces.
pub struct Fx {
    pub w: World,
    pub lint: watch::Sender<LintState>,
    pub catalog: Arc<Catalog>,
    /// The ledger the provider service's durable intents go to.
    pub ledger: Arc<FakeLedger>,
}

/// `fortd.toml` with a readable forbidden set: docker0 172.17.0.1, the API on 10.0.1.12.
pub fn config() -> DaemonConfig {
    let mut cfg = DaemonConfig::default();
    "172.17.0.1".clone_into(&mut cfg.openshell.docker0_ip);
    cfg.api.listen = "10.0.1.12:7443".parse().unwrap();
    cfg
}

pub async fn fx() -> Fx {
    fx_with(&["sre", "fort"]).await
}

/// [`fx`] over a world whose first apply declared only `names` (none: no project at all, as
/// before `CreateProject`), each ensured in the fake runtime.
pub async fn fx_with(names: &[&str]) -> Fx {
    let mut w = world_build(Arc::new(FakeStore::new()), config(), None, |d| {
        d.profiles = Arc::new(Profiles);
    });
    grant_all(&w, 1);
    if !names.is_empty() {
        apply(&w, &projects(names), "").await.unwrap();
    }
    for name in names {
        let p = ProjectRepo::resolve(&*w.store, &OrgId::default(), name)
            .await
            .unwrap()
            .unwrap();
        let spec = ProjectRuntimeSpec {
            id: p.id,
            name: p.name.clone(),
        };
        let op = OpId::from_random(ulid::Ulid::generate().to_bytes());
        w.runtime.ensure_project(&spec, op).await.unwrap();
    }
    let sentinel = Profiles
        .render(&ProviderRecord {
            profile_id: "arc-fort-probe-sentinel".to_owned(),
            ..register::record()
        })
        .unwrap();
    let catalog = Arc::new(Catalog::build(&[], &Profiles, sentinel).unwrap());
    let (lint, rx) = watch::channel(LintState::Ready {
        stable_placeholder: true,
    });
    let requests = services(&w).deps.api_requests.clone();
    let ledger = Arc::new(FakeLedger::new());
    w.deps.providers = Some(ProviderApi::new(
        catalog.clone(),
        rx,
        w.store.clone(),
        requests,
        ledger.clone(),
        Duration::from_secs(5),
    ));
    Fx {
        w,
        lint,
        catalog,
        ledger,
    }
}

/// A fresh request id.
pub fn rid() -> String {
    OpId::from_random(ulid::Ulid::generate().to_bytes()).to_string()
}

/// The parameters of each kind, as the CLI sends them.
pub fn params(kind: &str) -> Value {
    match kind {
        "anthropic" => json!({"kind": "anthropic"}),
        "openai" => json!({"kind": "openai"}),
        "azure-openai" => {
            json!({"kind": "azure-openai", "endpoint": "https://acme.openai.azure.com"})
        }
        "openai-compatible" => compat("https://llm.example.com/v1", &[]),
        "bedrock" => json!({"kind": "bedrock", "regions": ["us-east-1"], "fips": false,
            "role_arn": "arn:aws:iam::123456789012:role/fort"}),
        "bedrock-static" => json!({"kind": "bedrock", "regions": ["us-east-1"], "fips": false}),
        "vertex" => json!({"kind": "vertex", "project_id": "acme-123", "regions": ["us-east5"],
            "client_email": "fort@acme-123.iam.gserviceaccount.com"}),
        _ => panic!("no such kind"),
    }
}

/// openai-compatible at `url`, bearer auth, with `allowed_ips`.
pub fn compat(url: &str, allowed: &[&str]) -> Value {
    json!({"kind": "openai-compatible", "base_url": url, "auth": {"type": "bearer"},
        "key_env": "OPENAI_API_KEY", "base_url_env": "OPENAI_BASE_URL", "allowed_ips": allowed})
}

pub fn header(name: &str, kind: PbKind, mode: PbMode, p: Value, id: &str) -> RegisterHeader {
    RegisterHeader {
        project: "sre".to_owned(),
        name: name.to_owned(),
        kind: kind.into(),
        mode: mode.into(),
        params: json_struct(p),
        request_id: id.to_owned(),
    }
}

pub fn head(h: RegisterHeader) -> RegisterProviderRequest {
    RegisterProviderRequest {
        msg: Some(register_provider_request::Msg::Header(h)),
    }
}

pub fn part(field: SecretField, chunk: &[u8]) -> RegisterProviderRequest {
    RegisterProviderRequest {
        msg: Some(register_provider_request::Msg::Secret(SecretPart {
            field: field.into(),
            chunk: chunk.to_vec().into(),
        })),
    }
}

/// One client-streaming call of `msgs` to `path` as caller 1.
pub async fn stream<M: Message + Default>(
    w: &World,
    path: &str,
    msgs: &[impl Message],
) -> Result<M, Status> {
    let body = msgs.iter().flat_map(frame).collect();
    let resp = router(&w.deps)
        .oneshot(raw(path, body, Some("Bearer 1")))
        .await
        .unwrap();
    Ok(messages(resp).await?.remove(0))
}

pub async fn register(
    w: &World,
    msgs: &[RegisterProviderRequest],
) -> Result<RegisterProviderResponse, Status> {
    stream(w, REGISTER, msgs).await
}

/// An anthropic provider `name` with the marker as its key.
pub fn anthropic(name: &str, id: &str) -> Vec<RegisterProviderRequest> {
    let h = header(
        name,
        PbKind::Anthropic,
        PbMode::ApiKey,
        params("anthropic"),
        id,
    );
    vec![head(h), part(SecretField::ApiKey, MARKER.as_bytes())]
}

pub fn reason(s: &Status) -> String {
    detail_of(s).reason
}

/// Captured `tracing` output.
#[derive(Clone, Default)]
pub struct Logs(pub Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn prv_unwired_unavailable() {
    // With no `ProviderApi`, every RPC answers UNAVAILABLE, never success or an empty list.
    let w = world();
    grant_all(&w, 1);
    apply(&w, &projects(&["sre"]), "").await.unwrap();
    let list = w
        .unary::<ListProvidersResponse>(LIST, &ListProvidersRequest::default())
        .await;
    let get = GetProviderRequest {
        project: "sre".into(),
        name: "anthropic".into(),
    };
    let get = w.unary::<GetProviderResponse>(GET, &get).await;
    let del = DeleteProviderRequest {
        project: "sre".into(),
        name: "anthropic".into(),
        request_id: rid(),
    };
    let del = w
        .unary::<fort_proto::v1::DeleteProviderResponse>(DELETE, &del)
        .await;
    let reg = register(&w, &anthropic("anthropic", &rid())).await;
    let rot = RotateProviderRequest {
        msg: Some(rotate_provider_request::Msg::Header(RotateHeader {
            project: "sre".into(),
            name: "anthropic".into(),
            params: None,
            request_id: rid(),
        })),
    };
    let rot = stream::<fort_proto::v1::RotateProviderResponse>(&w, ROTATE, &[rot]).await;
    let codes = [
        list.unwrap_err().code(),
        get.unwrap_err().code(),
        del.unwrap_err().code(),
        reg.unwrap_err().code(),
        rot.unwrap_err().code(),
    ];
    assert_eq!(codes, [Code::Unavailable; 5]);
}

// contract: API-002
#[tokio::test]
async fn api_002_provider_responses() {
    let f = fx().await;
    let id = rid();
    let reg = register(&f.w, &anthropic("anthropic", &id)).await.unwrap();
    let p = reg.provider.clone().unwrap();
    assert_eq!((p.project.as_str(), p.name.as_str()), ("sre", "anthropic"));
    assert_eq!(p.status, "ready");
    assert_eq!(p.credential_env, vec!["ANTHROPIC_API_KEY"]);
    assert_eq!(p.profile_id, "arc-sre-anthropic");
    assert!(p.created_by.starts_with("principal:"), "{}", p.created_by);
    let list: ListProvidersResponse =
        f.w.unary(LIST, &ListProvidersRequest::default())
            .await
            .unwrap();
    assert_eq!(list.providers, vec![p.clone()]);
    let get = GetProviderRequest {
        project: "sre".into(),
        name: "anthropic".into(),
    };
    let got: GetProviderResponse = f.w.unary(GET, &get).await.unwrap();
    assert_eq!(got.provider.as_ref(), Some(&p));
    // A repeat of the request id answers the stored response, with no second create.
    let creates = f.w.runtime.calls().writes().len();
    let again = register(&f.w, &anthropic("anthropic", &id)).await.unwrap();
    assert_eq!(again, reg);
    assert_eq!(f.w.runtime.calls().writes().len(), creates);
    for bytes in [
        reg.encode_to_vec(),
        list.encode_to_vec(),
        got.encode_to_vec(),
    ] {
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains(MARKER));
    }
    // Paging: one per page, then the end.
    register(&f.w, &anthropic("second", &rid())).await.unwrap();
    let first: ListProvidersResponse =
        f.w.unary(
            LIST,
            &ListProvidersRequest {
                page_size: 1,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(first.providers.len(), 1);
    let next = ListProvidersRequest {
        page_size: 1,
        page_token: first.next_page_token.clone(),
        ..Default::default()
    };
    let second: ListProvidersResponse = f.w.unary(LIST, &next).await.unwrap();
    assert_eq!(second.providers[0].name, "second");
    assert!(second.next_page_token.is_empty());
}

// Owner decision `3B` on #442: an Anthropic provider registered with `"auth": "bearer"` keeps one
// credential under one env var. Only where OpenShell places the key changes (the profile), so the
// credential map registration and rotation send is the default's.
#[tokio::test]
async fn prv_anthropic_bearer_credential_map() {
    let f = fx().await;
    let mut h = header(
        "claude",
        PbKind::Anthropic,
        PbMode::ApiKey,
        json!({"kind": "anthropic", "auth": "bearer"}),
        &rid(),
    );
    h.project = "sre".to_owned();
    let req = vec![head(h), part(SecretField::ApiKey, MARKER.as_bytes())];
    let reg = register(&f.w, &req).await.unwrap();
    let p = reg.provider.clone().unwrap();
    assert_eq!(p.credential_env, vec!["ANTHROPIC_API_KEY"]);
    let ws = fort_core::runtime::WorkspaceRef::new("sre").unwrap();
    let name = fort_core::provider::ProviderName::new("claude").unwrap();
    assert_eq!(
        f.w.runtime.credential_names(&ws, &name),
        vec!["ANTHROPIC_API_KEY".to_owned()]
    );
    assert!(!String::from_utf8_lossy(&reg.encode_to_vec()).contains(MARKER));
}

// Coordinator decision on #442 (comment 7193501156): any `auth` but the two placements is
// refused at registration, before any runtime write.
#[tokio::test]
async fn prv_anthropic_auth_other_values_refused() {
    let f = fx().await;
    let before = f.w.runtime.calls().writes().len();
    for bad in [
        json!("none"),
        json!("header"),
        json!("Bearer"),
        json!({"type": "bearer"}),
        json!(null),
    ] {
        let h = header(
            "claude",
            PbKind::Anthropic,
            PbMode::ApiKey,
            json!({"kind": "anthropic", "auth": bad}),
            &rid(),
        );
        let req = vec![head(h), part(SecretField::ApiKey, MARKER.as_bytes())];
        let err = register(&f.w, &req).await.unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument, "{bad}");
    }
    assert_eq!(
        f.w.runtime.calls().writes().len(),
        before,
        "nothing reached the runtime"
    );
}

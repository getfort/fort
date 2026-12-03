//! The server compile environment and the DNS check, through `ValidateBundle` (`router()`) and
//! `server_env` directly.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fort_core::ActorRef;
use fort_core::identity::{Permission, Scope};
use fort_core::ledger::SystemRecord;
use fort_core::provider::{ProviderId, ProviderName, ProviderRecord, ProviderStatus};
use fort_core::runtime::OpId;
use fort_core::{ProjectId, TimestampMs};
use fort_proto::v1::{ErrorCode, ValidateBundleRequest, ValidateBundleResponse};
use fort_store::StoreError;
use fort_store::repos::ProviderRepo;
use fort_store::types::{BeginRotation, ProviderMeta, ProviderQuery, ProviderRow, Settle};
use fort_testkit::repos::FakeStore;
use fort_warden_policy::DnsCheck as _;
use tonic::Code;

use super::apply_dns::SystemDns;
use super::apply_env::{candidate_projects, landlock, server_env};
use super::policy_tests::{sre_bundle, with_ops};
use super::test_world::{Files, World, projects, source, tar, with_agent, world, world_tweaked};
use crate::error::tests::detail_of;

const VALIDATE: &str = "/fort.v1.PolicyService/ValidateBundle";

/// A provider store whose every call fails with one error.
struct Providers(StoreError);

#[async_trait]
impl ProviderRepo for Providers {
    async fn insert(&self, _: &ProviderRecord, _: SystemRecord) -> Result<(), StoreError> {
        Err(self.0.clone())
    }

    async fn set_status(
        &self,
        _: &ProviderId,
        _: ProviderStatus,
        _: Option<SystemRecord>,
    ) -> Result<(), StoreError> {
        Err(self.0.clone())
    }

    async fn mark_rotated(
        &self,
        _: &ProviderId,
        _: &ActorRef,
        _: SystemRecord,
    ) -> Result<(), StoreError> {
        Err(self.0.clone())
    }

    async fn delete(&self, _: &ProviderId, _: SystemRecord) -> Result<(), StoreError> {
        Err(self.0.clone())
    }

    async fn list(&self, _: ProviderQuery) -> Result<Vec<ProviderRecord>, StoreError> {
        Err(self.0.clone())
    }

    async fn get_by_name(
        &self,
        _: &ProjectId,
        _: &ProviderName,
    ) -> Result<Option<ProviderRow>, StoreError> {
        Err(self.0.clone())
    }

    async fn rows(&self, _: ProviderQuery) -> Result<Vec<ProviderRow>, StoreError> {
        Err(self.0.clone())
    }

    async fn register(
        &self,
        _: &ProviderRecord,
        _: &ProviderMeta,
        _: Option<SystemRecord>,
    ) -> Result<(), StoreError> {
        Err(self.0.clone())
    }

    async fn set_op(&self, _: &ProviderId, _: OpId, _: TimestampMs) -> Result<(), StoreError> {
        Err(self.0.clone())
    }

    async fn begin_rotation(&self, _: BeginRotation) -> Result<(), StoreError> {
        Err(self.0.clone())
    }

    async fn settle(&self, _: Settle) -> Result<(), StoreError> {
        Err(self.0.clone())
    }
}

/// A viewer world whose provider store fails every call with `e`.
fn providers_failing(e: StoreError) -> World {
    let w = world_tweaked(Arc::new(FakeStore::new()), |d| {
        d.providers = Arc::new(Providers(e));
    });
    w.authz.grant(1, Permission::PolicyRead, Scope::Global);
    w
}

async fn validate(w: &World, files: &Files) -> Result<ValidateBundleResponse, tonic::Status> {
    let req = ValidateBundleRequest {
        project: String::new(),
        bundle: source(files),
    };
    w.unary(VALIDATE, &req).await
}

/// `a1` in `sre` (beside `ops`) with one egress entry to `host`.
fn egress_to(host: &str) -> Files {
    let f = with_ops(projects(&["sre"]), "sre");
    let extra = format!(
        "egress:\n  - name: api\n    host: {host}\n    ports: [443]\n    access: read-only\n"
    );
    with_agent(f, "sre", "a1", &extra)
}

fn codes(v: &ValidateBundleResponse) -> Vec<&str> {
    v.diagnostics.iter().map(|d| d.code.as_str()).collect()
}

// contract: POL-013
#[tokio::test]
async fn apply_env_provider_store_error_fails() {
    // A provider store that answers with an error never becomes an empty catalog: the call fails.
    let w = providers_failing(StoreError::Busy);
    let err = validate(&w, &sre_bundle()).await.unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);
    assert_eq!(detail_of(&err).code, ErrorCode::StoreBusy as i32);
    let w = providers_failing(StoreError::Io);
    let err = validate(&w, &sre_bundle()).await.unwrap_err();
    assert_eq!(err.code(), Code::Internal);
    let s = w.deps.services_handle().unwrap().0;
    assert!(server_env(&s, None, &BTreeSet::new()).await.is_err());
}

// contract: POL-013
#[tokio::test]
async fn apply_env_provider_shell_fails() {
    // The `NotImplemented` fallback is gone (M10c2): a store answering it fails the call.
    let w = providers_failing(StoreError::NotImplemented);
    let err = validate(&w, &sre_bundle()).await.unwrap_err();
    assert_eq!(err.code(), Code::Internal);
}

// contract: POL-013
#[tokio::test]
async fn apply_env_no_providers_is_empty() {
    // An empty provider table: the bundle compiles; the shipped provider hosts still refuse
    // egress.
    let w = world();
    w.authz.grant(1, Permission::PolicyRead, Scope::Global);
    let v = validate(&w, &sre_bundle()).await.unwrap();
    assert!(v.ok, "{:?}", v.diagnostics);
    let v = validate(&w, &egress_to("api.anthropic.com")).await.unwrap();
    assert!(!v.ok);
    assert!(codes(&v).contains(&"POL-E0603"), "{:?}", codes(&v));
}

#[tokio::test]
async fn apply_env_provider_maps_empty_without_providers() {
    let w = world();
    let s = w.deps.services_handle().unwrap().0;
    let names = candidate_projects(&tar(&sre_bundle()));
    let want: BTreeSet<_> = ["billing", "sre"]
        .iter()
        .map(|n| n.parse().unwrap())
        .collect();
    assert_eq!(names, want);
    let env = server_env(&s, None, &names).await.unwrap();
    let server = env.server.unwrap();
    assert!(server.registered_providers.is_empty());
    assert!(server.registered_provider_env.is_empty());
    // No project row exists yet, so no stored secret either.
    assert!(server.tool_secrets.is_empty());
    assert!(server.dns.is_some());
    assert_eq!(env.provider_hosts.len(), 1);
    assert!(!env.allow_reserved_projects);
    assert_eq!(
        landlock(&s.config),
        fort_core::runtime::LandlockCompatibility::HardRequirement
    );
    // An unreadable tar names no project: the compile reports it.
    assert!(candidate_projects(b"not a tar").is_empty());
}

// design/01 §3.4 (W0603: an egress hostname resolving into a governed backend CIDR)
#[tokio::test]
async fn apply_dns_warns_on_governed_cidr() {
    let w = world();
    w.authz.grant(1, Permission::PolicyRead, Scope::Global);
    let files = egress_to("api.example.com");
    let inside: IpAddr = "10.20.1.5".parse().unwrap();
    w.dns
        .0
        .lock()
        .unwrap()
        .insert("api.example.com".to_owned(), vec![inside]);
    let v = validate(&w, &files).await.unwrap();
    assert!(v.ok, "a warning never blocks: {:?}", v.diagnostics);
    assert!(codes(&v).contains(&"POL-W0603"), "{:?}", codes(&v));
    // An address outside every backend: no warning.
    let outside: IpAddr = "192.0.2.7".parse().unwrap();
    w.dns
        .0
        .lock()
        .unwrap()
        .insert("api.example.com".to_owned(), vec![outside]);
    let v = validate(&w, &files).await.unwrap();
    assert!(!codes(&v).contains(&"POL-W0603"), "{:?}", codes(&v));
    // A resolver failure: no warning, and the bundle still validates.
    w.dns.0.lock().unwrap().clear();
    let v = validate(&w, &files).await.unwrap();
    assert!(v.ok);
    assert!(!codes(&v).contains(&"POL-W0603"), "{:?}", codes(&v));
}

#[test]
fn apply_dns_system_resolver_answers_within_the_timeout() {
    let dns = SystemDns {
        timeout: Duration::from_secs(2),
    };
    let addrs = dns.resolve("localhost").unwrap();
    assert!(addrs.iter().all(IpAddr::is_loopback), "{addrs:?}");
    assert_eq!(SystemDns::default().timeout, Duration::from_secs(2));
}

#[test]
fn apply_dns_uses_configured_timeout() {
    use fort_config::{ConfigDuration, policy::PolicyConfig};
    let policy = PolicyConfig {
        dns_timeout: ConfigDuration::from_millis(150),
    };
    assert_eq!(
        SystemDns::from_config(&policy).timeout,
        Duration::from_millis(150)
    );
    assert_eq!(SystemDns::default().timeout, Duration::from_secs(2));
}

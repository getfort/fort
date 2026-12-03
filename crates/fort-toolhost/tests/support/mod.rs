//! Shared fixtures: a sample tool-server spec, a verified image, a build context, and
//! `MapSecrets`, a `ToolSecrets` fake that reveals from a map and lists versions.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

pub mod host;
pub mod observation;
pub mod twin;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::policy_ir::{CredentialRef, EnvName, HealthCheck, McpOptions, ProjectName};
use fort_core::{ActorRef, ProjectId, TimestampMs};
use fort_testkit::docker::OpHold;
use fort_toolhost::container::ImageInfo;
use fort_toolhost::container::builder::BuildContext;
use fort_toolhost::{
    Resources, RevealKey, SecretError, SecretKind, SecretMeta, SecretName, SecretValue,
    ToolSecrets, ToolServerId, ToolServerName, ToolServerSpec,
};
use zeroize::Zeroizing;

/// The credential the sample spec injects.
pub const KUBE_TOKEN: &str = "s3cr3t-kube-value";
/// The registry password of the sample registry secret.
pub const REGISTRY_PASSWORD: &str = "reg-pass-xyz";
/// The relay token of the sample context.
pub const RELAY_TOKEN: &str = "relay-token-abc";

pub fn name(s: &str) -> SecretName {
    SecretName::new(s).unwrap()
}

/// `ops` in project `01…`: one credential, `run_as` unset, image user decides.
pub fn spec() -> ToolServerSpec {
    ToolServerSpec {
        id: ToolServerId::from_ulid(ulid::Ulid::from_parts(1, 1)),
        project: ProjectId::from_ulid(ulid::Ulid::from_parts(1, 2)),
        name: ToolServerName::new("ops").unwrap(),
        image: format!("ghcr.io/acme/ops:1.2@sha256:{}", "a".repeat(64))
            .parse()
            .unwrap(),
        registry_auth: None,
        port: 8080,
        path: "/mcp".into(),
        command: Vec::new(),
        args: Vec::new(),
        run_as: None,
        allow_root: false,
        env: BTreeMap::from([("LOG_LEVEL".to_owned(), "info".to_owned())]),
        credentials: vec![CredentialRef {
            secret: name("kube-token"),
            env: EnvName::new("KUBE_TOKEN").unwrap(),
        }],
        backends: Vec::new(),
        resources: Resources {
            cpus_milli: 500,
            memory_mb: 256,
            pids: 128,
        },
        health: HealthCheck::Tcp,
        mcp: McpOptions {
            versions: BTreeSet::new(),
            max_body_bytes: 1 << 20,
        },
        response_headers_timeout: Duration::from_secs(30),
        probe: None,
    }
}

/// The verified image for [`spec`], running as uid 10001.
pub fn image() -> ImageInfo {
    ImageInfo {
        id: format!("sha256:{}", "b".repeat(64)),
        repo_digests: vec![format!("ghcr.io/acme/ops@sha256:{}", "a".repeat(64))],
        user: "10001".to_owned(),
    }
}

/// The name Fort gives `spec`'s container: `arc-tool-<project>-<server>-<rev>-<full lowercase
/// id>` (design/10 §3.2). The one place a test spells the scheme.
pub fn container_name(spec: &ToolServerSpec, project: &str, rev: u32) -> String {
    let id = spec.id.to_lowercase();
    format!("arc-tool-{project}-{}-{rev}-{id}", spec.name)
}

pub fn ctx(probe_id: Option<&str>) -> BuildContext {
    BuildContext {
        project_name: ProjectName::new("acme").unwrap(),
        rev: 3,
        relay_token: Zeroizing::new(RELAY_TOKEN.to_owned()),
        probe_id: probe_id.map(str::to_owned),
    }
}

/// Reveals from a map; `broken` makes every reveal a store failure, `list_broken` every list.
#[derive(Default)]
pub struct MapSecrets {
    pub values: Mutex<HashMap<String, Vec<u8>>>,
    pub versions: Mutex<HashMap<String, u32>>,
    pub broken: bool,
    pub list_broken: AtomicBool,
    /// Set by the next `reveal` just before it reads: a rotation racing the reader.
    pub rotate_on_reveal: Mutex<Option<(String, Vec<u8>)>>,
    /// Holds the next `reveal` before it reads, until released (a credential read in flight).
    pub reveal_hold: Mutex<Option<Arc<OpHold>>>,
}

impl MapSecrets {
    /// The secrets [`spec`] needs, plus a valid registry secret called `registry`.
    pub fn sample() -> Self {
        let s = Self::default();
        s.set("kube-token", KUBE_TOKEN.as_bytes());
        let reg =
            format!(r#"{{"server":"ghcr.io","username":"bot","password":"{REGISTRY_PASSWORD}"}}"#);
        s.set("registry", reg.as_bytes());
        s
    }

    pub fn set(&self, name: &str, value: &[u8]) {
        self.values
            .lock()
            .unwrap()
            .insert(name.to_owned(), value.to_vec());
        self.versions.lock().unwrap().insert(name.to_owned(), 1);
    }

    /// Holds the next `reveal` until the returned hold is released.
    pub fn hold_reveal(&self) -> Arc<OpHold> {
        let h = Arc::new(OpHold::default());
        *self.reveal_hold.lock().unwrap() = Some(h.clone());
        h
    }

    /// A new version of `name` (same value): a rotation.
    pub fn bump(&self, name: &str) {
        *self.versions.lock().unwrap().get_mut(name).unwrap() += 1;
    }

    fn version(&self, name: &str) -> u32 {
        self.versions
            .lock()
            .unwrap()
            .get(name)
            .copied()
            .unwrap_or(1)
    }
}

#[async_trait]
impl ToolSecrets for MapSecrets {
    async fn put(
        &self,
        _: &ProjectId,
        _: &SecretName,
        _: SecretKind,
        _: SecretValue,
        _: &ActorRef,
    ) -> Result<SecretMeta, SecretError> {
        Err(SecretError::NotImplemented { what: "put" })
    }

    async fn list(&self, project: &ProjectId) -> Result<Vec<SecretMeta>, SecretError> {
        if self.list_broken.load(Ordering::SeqCst) {
            return Err(SecretError::Decrypt);
        }
        let names: Vec<String> = self.values.lock().unwrap().keys().cloned().collect();
        let meta = |n: String| SecretMeta {
            project: *project,
            version: self.version(&n),
            name: name(&n),
            kind: SecretKind::Opaque,
            created_by: ActorRef::system(),
            updated_by: ActorRef::system(),
            created_at: TimestampMs::from_millis(0),
            updated_at: TimestampMs::from_millis(0),
        };
        Ok(names.into_iter().map(meta).collect())
    }

    async fn delete(&self, _: &ProjectId, _: &SecretName, _: &ActorRef) -> Result<(), SecretError> {
        Err(SecretError::NotImplemented { what: "delete" })
    }

    async fn reveal(
        &self,
        _: &ProjectId,
        name: &SecretName,
        _: &RevealKey,
    ) -> Result<(SecretValue, u32), SecretError> {
        let hold = self.reveal_hold.lock().unwrap().take();
        if let Some(h) = hold {
            h.wait().await;
        }
        if self.broken {
            return Err(SecretError::Decrypt);
        }
        if let Some((n, v)) = self.rotate_on_reveal.lock().unwrap().take() {
            self.set(&n, &v);
            self.bump(&n);
        }
        let values = self.values.lock().unwrap();
        let v = values.get(name.as_str()).ok_or(SecretError::NotFound)?;
        Ok((SecretValue::new(v.clone()), self.version(name.as_str())))
    }
}

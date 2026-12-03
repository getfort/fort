//! What the e2e suites share (task M18a): the data, the fakes and the CA the run trusts. A
//! suite includes this file with `#[path = "../../common/mod.rs"] mod common;`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test support: a failed step fails the test"
)]
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use fort_testkit::idp::{FakeIdp, TlsConfig};
use fort_testkit::model_server::{FakeModelServer, ModelServerConfig};

#[path = "data.rs"]
pub mod data;

/// Where the CA the run trusts is installed.
pub const CA_PATH: &str = "/usr/local/share/ca-certificates/fort-e2e.crt";

/// The fakes a suite starts and keeps up for the whole run.
pub struct Fakes {
    /// The OIDC issuer over TLS (`fort up` accepts only an https issuer).
    pub idp: FakeIdp,
    /// The model API the provider points at, on the fake address, port 443.
    pub model: FakeModelServer,
    /// The CA that signed the IdP's certificate.
    pub idp_ca_pem: String,
}

/// The model server for `cfg`, under the CA `cargo xtask e2e` made for this run when `run` holds
/// one (`<run>/model-ca/ca.pem` and `ca.key`): the run's derived supervisor image carries its
/// certificate (`cargo xtask e2e` builds it for a suite with the `model-ca` marker), which is
/// how the sandbox proxy comes to trust the fake. Without one, a fresh CA that only the host
/// trusts.
pub async fn start_model(
    cfg: ModelServerConfig,
    run: Option<&Path>,
) -> Result<FakeModelServer, String> {
    let dir = run.map(|r| r.join("model-ca"));
    let Some(dir) = dir.filter(|d| d.join("ca.pem").exists()) else {
        return FakeModelServer::start(cfg)
            .await
            .map_err(|e| format!("fake model server: {e}"));
    };
    let read = |name: &str| {
        std::fs::read_to_string(dir.join(name)).map_err(|e| format!("model CA {name}: {e}"))
    };
    FakeModelServer::start_with_ca(cfg, &read("ca.pem")?, &read("ca.key")?)
        .await
        .map_err(|e| format!("fake model server: {e}"))
}

/// Starts the IdP over TLS and the model server on `model_addr:443`.
pub async fn start_fakes(model_addr: &str) -> Fakes {
    let (tls, idp_ca_pem) = TlsConfig::generate(&[]).expect("test CA");
    let idp = FakeIdp::start_tls(&tls).await.expect("fake IdP");
    let bind: SocketAddr = format!("{model_addr}:443")
        .parse()
        .expect("model server address");
    let cfg = model_config(bind);
    let run = std::env::var_os("FORT_E2E_RUN").map(PathBuf::from);
    let model = start_model(cfg, run.as_deref())
        .await
        .expect("fake model server");
    Fakes {
        idp,
        model,
        idp_ca_pem,
    }
}

/// Trusts `pem` system-wide for the run; undone by [`untrust_ca`] (the guard below does it).
pub fn trust_ca(pem: &str) {
    std::fs::write(CA_PATH, pem).expect("write CA");
    let status = Command::new("update-ca-certificates")
        .status()
        .expect("update-ca-certificates");
    assert!(status.success());
}

/// Removes the CA [`trust_ca`] installed.
pub fn untrust_ca() {
    let _ = std::fs::remove_file(CA_PATH);
    let _ = Command::new("update-ca-certificates")
        .arg("--fresh")
        .status();
}

/// Trusts a CA until dropped.
pub struct TrustedCa;

impl TrustedCa {
    /// Installs `pem`.
    pub fn new(pem: &str) -> Self {
        trust_ca(pem);
        Self
    }
}

impl Drop for TrustedCa {
    fn drop(&mut self) {
        untrust_ca();
    }
}

/// The directory of a fixture under `tests/e2e/common/fixtures/`.
pub fn fixture(root: &Path, name: &str) -> std::path::PathBuf {
    root.join("tests/e2e/common/fixtures").join(name)
}

/// The model server's config: the keys the fixture's provider is given.
pub fn model_config(bind: SocketAddr) -> ModelServerConfig {
    ModelServerConfig {
        hosts: vec![],
        bind,
        anthropic_key: MODEL_KEY.to_owned(),
        openai_key: MODEL_KEY.to_owned(),
        azure_key: MODEL_KEY.to_owned(),
        azure_deployments: vec![],
        aws_base: fort_testkit::fake_sts::Credentials {
            access_key: "AKIAE2E".to_owned(),
            secret: "e2e-secret".to_owned(),
            session_token: None,
        },
        google_accounts: vec![],
    }
}

/// The API key the fixture's provider is registered with.
pub const MODEL_KEY: &str = "fort-e2e-model-key";

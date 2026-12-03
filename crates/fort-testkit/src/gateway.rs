//! `MockGateway`: drives the interceptor shell as the OpenShell gateway does (design/07 §7.1).
//! Both sockets live in a temp dir, with the test user as `gateway_user` and its primary group
//! as `socket_group`; each call carries an extension JWT for its socket, minted by a
//! [`TokenMinter`], and bodies are the `ProtoJSON` the gateway would send ([`proto_json`]).

use std::collections::BTreeMap;
use std::sync::Arc;

use fort_config::interceptor::InterceptorConfig as Section;
use fort_core::control_plane::ControlPlaneGuard;
use fort_core::provider::ProfileCatalogSource;
use fort_core::{Clock, TimestampMs};
use fort_openshell::interceptor::routes::SERVICE;
use fort_openshell::interceptor::testing::SentinelOnly;
pub use fort_openshell::interceptor::testing::{
    Binding, Evaluation, Gateway, InterceptorClient, Manifest, Phase, RpcError, TestShell, Verdict,
    proto_json,
};
use fort_openshell::interceptor::{InstanceRole, InterceptorConfig, InterceptorDeps};
use serde_json::{Value, json};

use crate::supervisor::{Claims, TempDir, TokenMinter};

/// A setup failure.
#[derive(Debug, thiserror::Error)]
#[error("mock gateway: {0}")]
pub struct GatewayError(String);

fn err(e: impl std::fmt::Display) -> GatewayError {
    GatewayError(e.to_string())
}

/// The gateway, connected to both sockets of a running shell.
pub struct MockGateway {
    /// The shell (stop it with [`TestShell::stop`]).
    pub shell: TestShell,
    /// The shell's configuration.
    pub cfg: InterceptorConfig,
    validate: InterceptorClient,
    audit: InterceptorClient,
    minter: TokenMinter,
    clock: Arc<dyn Clock>,
}

impl MockGateway {
    /// A configuration with both sockets in `dir/icp` (made at start-up) and the key files in `dir`, the test user as the
    /// gateway user and its primary group as the socket group; every other value is the default.
    pub fn config(dir: &TempDir, minter: &TokenMinter) -> Result<InterceptorConfig, GatewayError> {
        let (pem, kid) = minter.write_files(dir.path()).map_err(err)?;
        let interceptor = Section {
            // In a child directory that does not exist yet: start-up creates it with the owner,
            // group and mode a real host has (design/11 §3.3).
            socket: dir.path().join("icp").join("validate.sock"),
            audit_socket: dir.path().join("icp").join("audit.sock"),
            gateway_user: id("-un")?,
            socket_group: id("-gn")?,
            gateway_jwt_public_key: pem,
            gateway_jwt_kid_path: kid,
            ..Section::default()
        };
        Ok(InterceptorConfig { interceptor })
    }

    /// Starts the shell with [`Self::config`] in `dir`.
    pub async fn start(
        dir: &TempDir,
        minter: TokenMinter,
        guard: Arc<dyn ControlPlaneGuard>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, GatewayError> {
        let cfg = Self::config(dir, &minter)?;
        Self::start_with(cfg, minter, guard, clock).await
    }

    /// Starts the shell with `cfg` and connects to both sockets; it serves the sentinel alone.
    pub async fn start_with(
        cfg: InterceptorConfig,
        minter: TokenMinter,
        guard: Arc<dyn ControlPlaneGuard>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, GatewayError> {
        Self::start_serving(cfg, minter, guard, clock, Arc::new(SentinelOnly)).await
    }

    /// [`Self::start_with`], serving `profiles` as the provider-profile catalogue (M10c).
    pub async fn start_serving(
        cfg: InterceptorConfig,
        minter: TokenMinter,
        guard: Arc<dyn ControlPlaneGuard>,
        clock: Arc<dyn Clock>,
        profiles: Arc<dyn ProfileCatalogSource>,
    ) -> Result<Self, GatewayError> {
        let deps = InterceptorDeps {
            guard,
            clock: Arc::clone(&clock),
            profiles,
        };
        let shell = TestShell::start(cfg.clone(), deps).map_err(err)?;
        let connect = |role: InstanceRole| InterceptorClient::connect(role.socket(&cfg));
        let validate = connect(InstanceRole::Validate)
            .await
            .map_err(|e| err(e.message))?;
        let audit = connect(InstanceRole::Audit)
            .await
            .map_err(|e| err(e.message))?;
        Ok(Self {
            shell,
            cfg,
            validate,
            audit,
            minter,
            clock,
        })
    }

    /// The client of `role`'s socket.
    pub fn client(&self, role: InstanceRole) -> InterceptorClient {
        match role {
            InstanceRole::Validate => self.validate.clone(),
            InstanceRole::Audit => self.audit.clone(),
        }
    }

    /// The signing key.
    pub fn minter(&self) -> &TokenMinter {
        &self.minter
    }

    /// Signs `claims`.
    pub fn sign(&self, claims: &Claims) -> Result<String, GatewayError> {
        self.minter
            .sign(&claims.header(&self.minter), &claims.body)
            .map_err(err)
    }

    /// A valid token for `role`'s socket, issued now.
    pub fn token(&self, role: InstanceRole) -> Result<String, GatewayError> {
        let aud = role.audience(&self.cfg);
        self.sign(&Claims::interceptor(self.clock.now(), &aud))
    }

    /// The evaluation the gateway sends for `method` on `role`'s socket.
    pub fn evaluation(
        &self,
        role: InstanceRole,
        method: &str,
        principal: BTreeMap<String, String>,
        phase: Phase,
    ) -> Evaluation {
        let prefix = match role {
            InstanceRole::Validate => "arc-v",
            InstanceRole::Audit => "arc-pc",
        };
        Evaluation {
            interceptor_name: role.instance_name(&self.cfg).to_owned(),
            binding_id: kebab(prefix, method),
            service: SERVICE.to_owned(),
            method: method.to_owned(),
            principal,
            phase,
        }
    }

    /// `VALIDATE` of `method`'s request `body` (read as the typed message, then `ProtoJSON`).
    pub async fn validate(
        &self,
        method: &str,
        principal: BTreeMap<String, String>,
        body: Value,
    ) -> Result<Verdict, RpcError> {
        let body = proto_json(method, true, body).map_err(rpc)?;
        let e = self.evaluation(
            InstanceRole::Validate,
            method,
            principal,
            Phase::Validate(body),
        );
        self.evaluate_raw(
            InstanceRole::Validate,
            Some(self.token(InstanceRole::Validate).map_err(mock)?),
            &e,
        )
        .await
    }

    /// `POST_COMMIT` of `method`'s `response`.
    pub async fn post_commit(
        &self,
        method: &str,
        principal: BTreeMap<String, String>,
        response: Value,
    ) -> Result<Verdict, RpcError> {
        let body = proto_json(method, false, response).map_err(rpc)?;
        let e = self.evaluation(
            InstanceRole::Audit,
            method,
            principal,
            Phase::PostCommit(body),
        );
        self.evaluate_raw(
            InstanceRole::Audit,
            Some(self.token(InstanceRole::Audit).map_err(mock)?),
            &e,
        )
        .await
    }

    /// `Evaluate` on `role`'s socket with any token and evaluation.
    pub async fn evaluate_raw(
        &self,
        role: InstanceRole,
        token: Option<String>,
        e: &Evaluation,
    ) -> Result<Verdict, RpcError> {
        self.client(role).evaluate(token.as_deref(), e).await
    }

    /// `Describe` on `role`'s socket with a valid token and `gateway` metadata.
    pub async fn describe(
        &self,
        role: InstanceRole,
        gateway: Option<&Gateway>,
    ) -> Result<Manifest, RpcError> {
        let token = self.token(role).map_err(mock)?;
        self.client(role).describe(Some(&token), gateway).await
    }
}

fn rpc(message: String) -> RpcError {
    RpcError {
        code: "InvalidArgument".into(),
        message,
    }
}

#[allow(clippy::needless_pass_by_value, reason = "used as `map_err(mock)`")]
fn mock(e: GatewayError) -> RpcError {
    RpcError {
        code: "Internal".into(),
        message: e.to_string(),
    }
}

fn kebab(prefix: &str, method: &str) -> String {
    method.chars().fold(format!("{prefix}-"), |mut id, c| {
        if c.is_ascii_uppercase() && !id.ends_with('-') {
            id.push('-');
        }
        id.push(c.to_ascii_lowercase());
        id
    })
}

/// The test user's name (`-un`) or primary group (`-gn`).
fn id(flag: &str) -> Result<String, GatewayError> {
    let out = std::process::Command::new("/usr/bin/id")
        .arg(flag)
        .output()
        .map_err(err)?;
    let text = String::from_utf8(out.stdout).map_err(err)?;
    Ok(text.trim().to_owned())
}

/// Gateway metadata advertising protocol 1.0 and the interceptor contract.
pub fn contract_gateway() -> Gateway {
    let cap = "openshell.gateway-interceptor.contract".to_owned();
    Gateway {
        protocol: (1, 0),
        supported: vec![cap.clone()],
        required: vec![cap],
    }
}

impl Claims {
    /// A gateway token for an interceptor socket with audience `aud`, issued at `now` for five
    /// minutes, as the gateway mints it (design/07 §3.3).
    pub fn interceptor(now: TimestampMs, aud: &str) -> Self {
        let mut c = Self::gateway(now);
        c.set("aud", json!(aud));
        let iat = now.as_millis().div_euclid(1000);
        c.set("exp", json!(iat + 300));
        c
    }
}

/// Principal maps as the gateway builds them (design/07 §3.5).
pub mod principal {
    use std::collections::BTreeMap;

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// fortd's operator certificate with fingerprint `fp`.
    pub fn operator(fp: &str) -> BTreeMap<String, String> {
        map(&[
            ("kind", "operator"),
            ("provider", "mtls"),
            ("subject", "fortd"),
            ("certificate_sha256", fp),
        ])
    }

    /// A sandbox supervisor.
    pub fn sandbox(id: &str) -> BTreeMap<String, String> {
        map(&[
            ("kind", "sandbox"),
            ("sandbox_id", id),
            ("source", "bootstrap_jwt"),
            ("trust_domain", "openshell"),
        ])
    }

    /// A gateway user who signed in with `provider`.
    pub fn user(sub: &str, provider: &str) -> BTreeMap<String, String> {
        map(&[("kind", "user"), ("subject", sub), ("provider", provider)])
    }
}

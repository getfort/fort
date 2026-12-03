//! Daemon and CLI configuration: the complete `fortd.toml` schema (design/06 §5 lists the file
//! and the doc that owns each section, R37), TOML loading, `FORT_<SECTION>_<KEY>` environment
//! overrides, validation, the CLI's `config.toml` (design/05 §2.3, R40) and the key-file
//! registry (`keys`, R25).
//!
//! Every section struct carries its owning doc's defaults; unknown keys are errors; every
//! violation is reported at once as [`ConfigError::Invalid`], which `fortd` maps to exit 78
//! (OPS-018). No key can make an enforcement error allow (SEC-008).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod a2a;
pub mod approvals;
pub mod auth;
mod check;
pub mod cli;
pub mod console;
pub mod daemon;
pub mod disk;
mod duration;
mod env;
mod error;
pub mod gate;
pub mod install_record;
pub mod interceptor;
pub mod keys;
pub mod ledger;
mod load;
pub mod manifest;
pub mod openshell;
pub mod policy;
pub mod probe;
pub mod providers;
pub mod toolhost;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use check::Ctx;
pub use cli::{CliConfig, CliContext};
pub use duration::{ConfigDuration, DurationError};
pub use error::{ConfigError, EXIT_CONFIG, Violation};
pub use load::{Env, load, load_cli, load_cli_str, load_str};

use a2a::A2aConfig;
use approvals::{ApprovalsConfig, SlackConfig, StepUpConfig};
use auth::AuthConfig;
use check::Checker;
use daemon::{ApiConfig, DaemonSection, LogConfig, MetricsConfig, StoreConfig};
use disk::DiskConfig;
use gate::{AttestConfig, GateConfig};
use interceptor::InterceptorConfig;
use ledger::LedgerConfig;
use openshell::{OpenShellConfig, ReconcilerConfig};
use policy::PolicyConfig;
use providers::ProvidersConfig;
use toolhost::{RelayConfig, SecretsConfig, ToolhostConfig};

/// `/etc/fort/fortd.toml`: one field per section, named as in the file.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonConfig {
    /// `[daemon]` (design/06).
    pub daemon: DaemonSection,
    /// `[log]` (design/06).
    pub log: LogConfig,
    /// `[store]` (design/06; design/15).
    pub store: StoreConfig,
    /// `[api]` (design/06).
    pub api: ApiConfig,
    /// `[openshell]` (design/06).
    pub openshell: OpenShellConfig,
    /// `[reconciler]` (design/06).
    pub reconciler: ReconcilerConfig,
    /// `[metrics]` (design/06).
    pub metrics: MetricsConfig,
    /// `[gate]` (design/02).
    pub gate: GateConfig,
    /// `[attest]` (design/02).
    pub attest: AttestConfig,
    /// `[interceptor]` (design/07).
    pub interceptor: InterceptorConfig,
    /// `[ledger]` (design/04).
    pub ledger: LedgerConfig,
    /// `[auth]` (design/05).
    pub auth: AuthConfig,
    /// `[approvals]` (design/03).
    pub approvals: ApprovalsConfig,
    /// `[step_up]` (design/03).
    pub step_up: StepUpConfig,
    /// `[slack]` (design/03).
    pub slack: SlackConfig,
    /// `[providers]` (design/08).
    pub providers: ProvidersConfig,
    /// `[toolhost]` (design/10).
    pub toolhost: ToolhostConfig,
    /// `[relay]` (design/10).
    pub relay: RelayConfig,
    /// `[secrets]` (design/10).
    pub secrets: SecretsConfig,
    /// `[disk]` (design/11).
    pub disk: DiskConfig,
    /// `[policy]` (design/01 §5).
    pub policy: PolicyConfig,
    /// `[a2a]` (design/13, post-v0).
    pub a2a: A2aConfig,
    /// `[console]` (design/17).
    pub console: console::ConsoleConfig,
    /// `[probe]` (design/16 §5).
    pub probe: probe::ProbeConfig,
}

impl DaemonConfig {
    /// Runs every section's validation and the cross-section checks; returns every
    /// violation, sorted by key, or `Ok`.
    pub fn validate(&self, ctx: Ctx) -> Result<(), ConfigError> {
        let mut c = Checker::new(ctx);
        self.daemon.validate(&mut c);
        self.store.validate(&mut c);
        self.api.validate(&mut c);
        self.openshell.validate(&mut c);
        self.reconciler.validate(&mut c);
        self.metrics.validate(&mut c);
        self.gate.validate(&mut c);
        self.attest.validate(&mut c);
        self.interceptor.validate(&mut c);
        self.ledger.validate(&mut c);
        self.auth.validate(&mut c);
        self.approvals.validate(&mut c);
        self.step_up.validate(&mut c);
        self.slack.validate(&mut c);
        self.providers.validate(&mut c);
        self.toolhost.validate(&mut c);
        self.relay.validate(&mut c);
        self.secrets.validate(&mut c);
        self.disk.validate(&mut c, self.ledger.min_free_bytes);
        self.policy.validate(&mut c);
        self.a2a.validate(&mut c);
        self.probe.validate(&mut c);
        self.console.validate(&mut c, &self.auth, &self.listeners());
        self.cross_checks(&mut c);
        let v = c.finish();
        if v.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Invalid(v))
        }
    }

    /// Every other fortd listener, by key, that `console.listen` must not clash with.
    fn listeners(&self) -> Vec<(&'static str, std::net::SocketAddr)> {
        let mut l = vec![
            ("api.listen", self.api.listen),
            ("gate.listen", self.gate.listen),
            ("metrics.listen", self.metrics.listen),
            ("ledger.otlp.listen", self.ledger.otlp.listen),
        ];
        if let Some(toolhost::RelayBind::Addr(a)) = self.relay.parsed_bind() {
            l.push(("relay.bind", std::net::SocketAddr::V4(a)));
        }
        l
    }

    /// Keys of different sections that must agree.
    fn cross_checks(&self, c: &mut Checker) {
        c.require(
            self.store.ledger_db == self.ledger.path,
            "ledger.path",
            "must equal store.ledger_db (both name ledger.db)",
        );
        c.require(
            self.interceptor.middleware_name == self.openshell.middleware_name,
            "interceptor.middleware_name",
            "must equal openshell.middleware_name",
        );
        c.require(
            self.gate.registration_name == self.openshell.middleware_name,
            "gate.registration_name",
            "must equal openshell.middleware_name",
        );
        let iss = format!("openshell-gateway:{}", self.interceptor.gateway_id);
        c.require(
            self.gate.jwt.issuer == iss,
            "gate.jwt.issuer",
            format!("must be {iss} (interceptor.gateway_id, R37)"),
        );
        c.require(
            self.relay.max_body_bytes == self.gate.max_payload_bytes,
            "relay.max_body_bytes",
            "must equal gate.max_payload_bytes (the gateway's max_payload_bytes, R14)",
        );
        let port_ok = match self.relay.parsed_bind() {
            Some(toolhost::RelayBind::Interface { port, .. }) => port == self.openshell.relay_port,
            Some(toolhost::RelayBind::Addr(a)) => a.port() == self.openshell.relay_port,
            None => true,
        };
        c.require(
            port_ok,
            "relay.bind",
            "port must equal openshell.relay_port",
        );
        self.key_layout_checks(c);
        self.docker0_checks(c);
    }

    /// `fort up` rotates the tool-secret KEK in, and manages only, `/var/lib/fort/keys`, so the
    /// merged config (file, `FORT_*` overrides and drop-ins) may not name another KEK file, nor,
    /// outside `FORT_DEV=1`, another keys directory (SPA-453).
    fn key_layout_checks(&self, c: &mut Checker) {
        c.require(
            self.secrets.kek_path == self.daemon.keys_dir.join("toolsecrets.kek"),
            "secrets.kek_path",
            "must be <daemon.keys_dir>/toolsecrets.kek, the file `fort up` rotates",
        );
        c.require(
            c.ctx.dev || self.daemon.keys_dir == std::path::Path::new(keys::KEYS_DIR),
            "daemon.keys_dir",
            format!(
                "`fort up` manages {} only (FORT_DEV=1 allows a development layout)",
                keys::KEYS_DIR
            ),
        );
    }

    /// The tool network and the relay sit beside docker0 (design/10 §5).
    fn docker0_checks(&self, c: &mut Checker) {
        let Ok(docker0) = self.openshell.docker0_ip.parse::<std::net::Ipv4Addr>() else {
            return;
        };
        c.require(
            !toolhost::subnet_contains(&self.toolhost.subnet, docker0),
            "toolhost.subnet",
            "must not overlap docker0 (openshell.docker0_ip)",
        );
        if let Some(toolhost::RelayBind::Addr(a)) = self.relay.parsed_bind() {
            c.require(
                *a.ip() == docker0,
                "relay.bind",
                "an address bind must be openshell.docker0_ip (sandboxes reach only docker0)",
            );
        }
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "key_layout_tests.rs"]
mod key_layout_tests;
#[cfg(test)]
#[path = "validate_tests.rs"]
mod validate_tests;

#[cfg(test)]
#[path = "gate_jwt_tests.rs"]
mod gate_jwt_tests;
#[cfg(test)]
#[path = "gate_store_timeout_tests.rs"]
mod gate_store_timeout_tests;

#[cfg(test)]
#[path = "ledger_tests.rs"]
mod ledger_tests;

#[cfg(test)]
mod local_auth_tests;

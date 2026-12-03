//! The CLI's `$XDG_CONFIG_HOME/fort/config.toml` (design/05 §2.3, R40): named contexts
//! (`[contexts.<name>]`, with design/06 §2.11's `project` and `output`) and the operator MCP
//! server's `[mcp]` section (design/09 §5). Credentials live beside it in
//! `credentials/<context>.json` (written by `fort-authn`, never here).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::{Checker, Ctx};
use crate::error::ConfigError;

/// The context used when `--context` is not given.
pub const DEFAULT_CONTEXT: &str = "default";

/// The CLI configuration file.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CliConfig {
    /// `[contexts.<name>]`.
    pub contexts: BTreeMap<String, CliContext>,
    /// `[mcp]` (design/09 §5).
    pub mcp: McpConfig,
}

/// `-o, --output` default of a context.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Output {
    /// Aligned columns.
    Table,
    /// proto3 JSON.
    Json,
    /// YAML.
    Yaml,
}

/// One daemon connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CliContext {
    /// `<host>:<port>` of the API.
    #[serde(default = "d_server")]
    pub server: String,
    /// SHA-256 of the API root certificate's DER, pinned at first login (AUTH-003).
    #[serde(default)]
    pub ca_fingerprint: Option<String>,
    /// Configured issuer handle used by `fort login`.
    #[serde(default)]
    pub issuer: Option<String>,
    /// Default `--project`.
    #[serde(default)]
    pub project: Option<String>,
    /// Default output format.
    #[serde(default)]
    pub output: Option<Output>,
}

fn d_server() -> String {
    "127.0.0.1:7443".into()
}

impl Default for CliContext {
    fn default() -> Self {
        Self {
            server: d_server(),
            ca_fingerprint: None,
            issuer: None,
            project: None,
            output: None,
        }
    }
}

/// A context name: `^[a-z0-9][a-z0-9_-]{0,63}$`, so it is always one safe file name.
pub fn context_name_ok(name: &str) -> bool {
    let mut b = name.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.len() <= 64
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

impl CliContext {
    /// The credential file of context `name` under the CLI config directory `dir`; `None`
    /// when `name` is not a valid context name.
    pub fn credentials_path(dir: &Path, name: &str) -> Option<PathBuf> {
        context_name_ok(name).then(|| dir.join("credentials").join(format!("{name}.json")))
    }
}

/// How the MCP server handles a step-up it cannot show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepUpFallback {
    /// Show the device code.
    ShowCode,
    /// Tell the human to use the CLI.
    CliOnly,
}

/// `[mcp]` (design/09 §5).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct McpConfig {
    /// Per daemon RPC, 1..=120 s.
    pub rpc_timeout_secs: u32,
    /// Step-up fallback.
    pub step_up_fallback: StepUpFallback,
    /// Directories bundles may be read from; empty means the working directory at launch.
    pub policy_roots: Vec<PathBuf>,
    /// Directories exports may be written to; empty means the working directory at launch.
    pub export_roots: Vec<PathBuf>,
    /// Confirmation token lifetime, 10..=600 s.
    pub confirm_ttl_secs: u32,
    /// `[mcp.limits]`.
    pub limits: McpLimits,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            rpc_timeout_secs: 10,
            step_up_fallback: StepUpFallback::ShowCode,
            policy_roots: Vec::new(),
            export_roots: Vec::new(),
            confirm_ttl_secs: 60,
            limits: McpLimits::default(),
        }
    }
}

/// `[mcp.limits]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct McpLimits {
    /// Largest untrusted value shown, 256..=65536.
    pub untrusted_value_bytes: u32,
    /// Largest raw ledger entry shown, 1024..=262144.
    pub raw_entry_bytes: u32,
    /// Largest tool result, 8 KiB..=1 MiB.
    pub result_bytes: u32,
}

impl Default for McpLimits {
    fn default() -> Self {
        Self {
            untrusted_value_bytes: 2048,
            raw_entry_bytes: 8192,
            result_bytes: 65_536,
        }
    }
}

impl CliConfig {
    /// The named context, or the default one when absent from the file.
    pub fn context(&self, name: &str) -> CliContext {
        self.contexts.get(name).cloned().unwrap_or_default()
    }

    /// Validates every key; all violations at once.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut c = Checker::new(Ctx::default());
        for (name, ctx) in &self.contexts {
            c.require(
                context_name_ok(name),
                "contexts",
                format!("`{name}` must match ^[a-z0-9][a-z0-9_-]{{0,63}}$"),
            );
            c.non_empty(&format!("contexts.{name}.server"), &ctx.server);
        }
        let m = &self.mcp;
        c.range("mcp.rpc_timeout_secs", m.rpc_timeout_secs, 1, 120);
        for (key, roots) in [
            ("mcp.policy_roots", &m.policy_roots),
            ("mcp.export_roots", &m.export_roots),
        ] {
            for r in roots {
                c.absolute(key, r);
            }
        }
        c.range("mcp.confirm_ttl_secs", m.confirm_ttl_secs, 10, 600);
        let l = &m.limits;
        c.range(
            "mcp.limits.untrusted_value_bytes",
            l.untrusted_value_bytes,
            256,
            65_536,
        );
        c.range(
            "mcp.limits.raw_entry_bytes",
            l.raw_entry_bytes,
            1024,
            262_144,
        );
        c.range("mcp.limits.result_bytes", l.result_bytes, 8192, 1_048_576);
        let v = c.finish();
        if v.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Invalid(v))
        }
    }
}

//! `/var/lib/fort/install.json` (design/11 §2.3): what `fort up` installed, the hash of every file
//! it rendered, the prerequisite overrides (OPS-005) and the install flags a later run reuses
//! (`inputs`, owner decision D10). It lives here, not in `fort-cli`, so the reconciler's drift
//! watcher can read it (R78). It holds no secret.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Where the record lives (design/11 §3.3: root:fort 0640).
pub const INSTALL_RECORD: &str = "/var/lib/fort/install.json";

/// The install record. Unknown fields are refused: a record this binary cannot fully read is
/// never silently rewritten.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallRecord {
    /// The installed Fort version.
    pub fort_version: String,
    /// The installed OpenShell version.
    pub openshell_version: String,
    /// The pair before the last upgrade.
    pub previous: Previous,
    /// docker0's IPv4 address.
    pub docker0_ip: String,
    /// The API's bind address (`--api-addr`).
    pub api_addr: String,
    /// The tool network's IPv4 CIDR.
    pub tools_subnet: String,
    /// The host firewall mode.
    pub firewall: FirewallMode,
    /// `"sha256:<hex>"` of each rendered file, by absolute path.
    pub rendered: BTreeMap<String, String>,
    /// The Docker packages `fort up` holds.
    pub held_packages: Vec<String>,
    /// The time-sync wait unit `fort up` enabled, if any.
    #[serde(default)]
    pub time_wait_unit: Option<String>,
    /// Prerequisite checks overridden by id (OPS-005), sorted.
    pub overrides: Vec<String>,
    /// The install flags a later run reuses (D10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs: Option<RecordedInputs>,
    /// When the record was written (RFC 3339, UTC).
    pub updated_at: String,
}

/// The versions before the last upgrade; `null` before any upgrade.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Previous {
    /// The previous Fort version.
    pub fort_version: Option<String>,
    /// The previous OpenShell version.
    pub openshell_version: Option<String>,
}

/// `--firewall`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallMode {
    /// `fort-firewall.service` with `firewall.nft`.
    Nftables,
    /// No host firewall rules.
    None,
}

/// The install flags that name no host resource (D10): no secret, no token-file path.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedInputs {
    /// `--api-name`s.
    #[serde(default)]
    pub api_names: Vec<String>,
    /// The `--oidc-*` flags, when given.
    #[serde(default)]
    pub oidc: Option<RecordedOidc>,
    /// The resolved console choice (SPA-515). Absent in older records: an absent console
    /// then stays off because the old default and a deliberate opt-out were indistinguishable.
    /// New records always write true or false; `--console` explicitly re-enables an opt-out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_enabled: Option<bool>,
    /// The `--console-*` flags, when the console was turned on. Absent from the file otherwise,
    /// so a record written before the console flags existed reads and writes back byte for
    /// byte. It holds the three file *paths*, never a file's contents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console: Option<RecordedConsole>,
    /// The `--slack-*` ids, when Slack was set up. Absent from the file otherwise, so a record
    /// written before Slack existed reads and writes back byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slack: Option<RecordedSlack>,
    /// The `--step-up-*` choices (SPA-435), when any was given. Absent otherwise, so an older
    /// record reads and writes back byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up: Option<RecordedStepUp>,
    /// `--ledger-retention-days` (SPA-435), when given: `ledger.retention.max_age_days`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_retention_days: Option<u32>,
    /// Local accounts are on (`--local-auth`, M25d): `auth.local.enabled = true`. Present means
    /// on; absent from the file otherwise, so an older record reads and writes back byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_auth: Option<RecordedLocal>,
}

/// `--local-auth`'s choices (M25d), recorded so a plain re-run keeps them. No secret and no
/// password: only the first administrator's username.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedLocal {
    /// `--local-admin-username`: the first administrator's account name (default `admin`).
    pub admin_username: String,
}

/// `--step-up-client-id`, and whether `fort up` installed a step-up client secret. Neither the
/// secret nor the path it was copied from is recorded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedStepUp {
    /// `step_up.oidc.client_id`, when given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// `/etc/fort/secrets/step_up.client_secret` is installed and rendered as
    /// `step_up.oidc.client_secret_path`.
    #[serde(default)]
    pub secret_installed: bool,
}

/// The console flags `fort up` reuses: not secrets. The TLS key and the OIDC client secret are
/// named by path only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedConsole {
    /// `--console-listen`.
    pub listen: SocketAddr,
    /// `--console-public-url`.
    pub public_url: String,
    /// `--console-tls-cert`.
    #[serde(default)]
    pub tls_cert: Option<PathBuf>,
    /// `--console-tls-key`.
    #[serde(default)]
    pub tls_key: Option<PathBuf>,
    /// `--console-environment-name`.
    #[serde(default)]
    pub environment_name: Option<String>,
    /// `--console-oidc-client-id`.
    #[serde(default)]
    pub oidc_client_id: Option<String>,
    /// `--console-oidc-client-secret-file`.
    #[serde(default)]
    pub oidc_client_secret_file: Option<PathBuf>,
}

/// `--slack-app-id`, `--slack-team-id`, `--slack-default-channel`: not secrets. The token files
/// are not recorded, nor their paths.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedSlack {
    /// The Slack app id.
    pub app_id: String,
    /// The workspace (team) id.
    pub team_id: String,
    /// The channel approvals go to by default.
    pub default_channel: String,
}

/// `--oidc-issuer`, `--oidc-client-id`, `--oidc-audience`, `--oidc-groups-claim`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedOidc {
    /// The issuer URL.
    pub issuer: String,
    /// The client id.
    pub client_id: String,
    /// The audience, when it differs from the client id.
    pub audience: Option<String>,
    /// The groups claim, when not `groups`.
    pub groups_claim: Option<String>,
}

/// The record cannot be read or written.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum InstallRecordError {
    /// Not JSON of the record's shape.
    #[error("install.json: {0}")]
    Invalid(String),
}

impl InstallRecord {
    /// Parses a record.
    pub fn parse(text: &str) -> Result<Self, InstallRecordError> {
        serde_json::from_str(text).map_err(|e| InstallRecordError::Invalid(e.to_string()))
    }

    /// Pretty JSON in field order, with a trailing LF.
    pub fn to_json(&self) -> Result<String, InstallRecordError> {
        serde_json::to_string_pretty(self)
            .map(|s| s + "\n")
            .map_err(|e| InstallRecordError::Invalid(e.to_string()))
    }

    /// Whether `other` equals this record except for `updated_at`.
    pub fn same_except_time(&self, other: &Self) -> bool {
        let strip = |r: &Self| Self {
            updated_at: String::new(),
            ..r.clone()
        };
        strip(self) == strip(other)
    }
}

#[cfg(test)]
#[path = "install_record_tests.rs"]
mod tests;

//! The files `fort up` writes besides the gateway's (design/11 §3.7–§3.9): `fortd.toml`, the
//! three systemd units and `firewall.nft`. Pure: same inputs, same bytes; M15b writes them.

use std::net::{Ipv4Addr, SocketAddr};

use fort_config::DaemonConfig;
use fort_config::auth::OidcIssuer;
use fort_config::toolhost::ToolhostConfig;
use serde::Deserialize;

/// The `fort up` flags that reach `fortd.toml` (design/11 §2.1, §3.8.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallInputs {
    /// `--api-addr`: the API listens on this address, port 7443 (R24).
    pub api_addr: Ipv4Addr,
    /// docker0's IPv4 address.
    pub docker0_ip: Ipv4Addr,
    /// `--oidc-*`, when an issuer was given.
    pub oidc: Option<OidcInputs>,
    /// Slack, when both token files exist and its ids are known; `None` leaves it off.
    pub slack: Option<SlackInputs>,
    /// `--step-up-client-id` (SPA-435): `step_up.oidc.client_id`.
    pub step_up_client_id: Option<String>,
    /// The installed step-up client secret (SPA-435): `step_up.oidc.client_secret_path` names
    /// [`STEP_UP_SECRET`](super::fsops::STEP_UP_SECRET) when set.
    pub step_up_secret: bool,
    /// `--ledger-retention-days` (SPA-435): `ledger.retention.max_age_days`.
    pub ledger_retention_days: Option<u32>,
    /// The operator console when on; `None` explicitly disables it, including on a rerun.
    pub console: Option<ConsoleInputs>,
    /// Local accounts (M25d): `auth.local.enabled = true`.
    pub local: bool,
}

/// The `[console]` keys `fort up` sets (design/17 §5); every other key keeps its default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleInputs {
    /// `console.listen`.
    pub listen: std::net::SocketAddr,
    /// `console.public_url`.
    pub public_url: String,
    /// `console.tls_cert`.
    pub tls_cert: Option<std::path::PathBuf>,
    /// `console.tls_key`.
    pub tls_key: Option<std::path::PathBuf>,
    /// `console.environment_name`.
    pub environment_name: Option<String>,
    /// `console.oidc.client_id`.
    pub oidc_client_id: Option<String>,
    /// `console.oidc.client_secret_file`.
    pub oidc_client_secret_file: Option<std::path::PathBuf>,
}

/// What `fort-config` requires to turn Slack on (design/03 §5): the token files alone are not
/// enough, so `fort up` passes these too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlackInputs {
    /// The Slack app id.
    pub app_id: String,
    /// The workspace (team) id.
    pub team_id: String,
    /// The channel approvals go to by default.
    pub default_channel: String,
}

/// `--oidc-issuer`, `--oidc-client-id`, `--oidc-audience`, `--oidc-groups-claim`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcInputs {
    /// The issuer URL.
    pub issuer: String,
    /// The client id.
    pub client_id: String,
    /// The audience; `None` means the client id.
    pub audience: Option<String>,
    /// The groups claim; `None` means `groups`.
    pub groups_claim: Option<String>,
}

/// A file cannot be rendered.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum RenderFileError {
    /// An input is invalid; the key, never the value.
    #[error("invalid {key}")]
    Invalid {
        /// The configuration key.
        key: &'static str,
    },
    /// The configuration could not be serialised.
    #[error("fortd.toml: {0}")]
    Serialize(String),
}

/// `fort-config`'s defaults with the install values set; every other key keeps its default.
pub fn fortd_config(i: &InstallInputs) -> Result<DaemonConfig, RenderFileError> {
    let mut cfg = DaemonConfig::default();
    cfg.api.listen = SocketAddr::from((i.api_addr, 7443));
    cfg.openshell.docker0_ip = i.docker0_ip.to_string();
    if let Some(sl) = &i.slack {
        cfg.slack.enabled = true;
        cfg.slack.app_id = Some(sl.app_id.clone());
        cfg.slack.team_id = Some(sl.team_id.clone());
        cfg.slack.default_channel = Some(sl.default_channel.clone());
    }
    if let Some(o) = &i.oidc {
        cfg.auth.oidc.issuers = vec![issuer(o)?];
    }
    cfg.step_up.oidc.client_id.clone_from(&i.step_up_client_id);
    if i.step_up_secret {
        cfg.step_up.oidc.client_secret_path = Some(super::fsops::STEP_UP_SECRET.path.into());
    }
    if let Some(days) = i.ledger_retention_days {
        cfg.ledger.retention.max_age_days = days;
    }
    cfg.auth.local.enabled = i.local;
    cfg.console.enabled = i.console.is_some();
    if let Some(c) = &i.console {
        cfg.console.listen = c.listen;
        cfg.console.public_url.clone_from(&c.public_url);
        cfg.console.tls_cert.clone_from(&c.tls_cert);
        cfg.console.tls_key.clone_from(&c.tls_key);
        cfg.console.environment_name.clone_from(&c.environment_name);
        cfg.console.oidc.client_id.clone_from(&c.oidc_client_id);
        cfg.console
            .oidc
            .client_secret_file
            .clone_from(&c.oidc_client_secret_file);
    }
    Ok(cfg)
}

/// One `default` issuer; the schema's serde defaults fill every key `fort up` does not set.
fn issuer(o: &OidcInputs) -> Result<OidcIssuer, RenderFileError> {
    let mut t = toml::Table::new();
    t.insert("name".into(), "default".into());
    t.insert("issuer".into(), o.issuer.clone().into());
    t.insert("client_id".into(), o.client_id.clone().into());
    if let Some(aud) = &o.audience {
        t.insert("audience".into(), aud.clone().into());
    }
    let groups = o.groups_claim.clone().unwrap_or_else(|| "groups".into());
    t.insert("groups_claim".into(), groups.into());
    t.insert("default".into(), true.into());
    OidcIssuer::deserialize(t).map_err(|_| RenderFileError::Invalid {
        key: "auth.oidc.issuers",
    })
}

/// `/etc/fort/fortd.toml` (design/11 §3.8.3): every key through `fort-config`'s schema.
pub fn fortd_toml(cfg: &DaemonConfig) -> Result<String, RenderFileError> {
    let body = toml::to_string(cfg).map_err(|e| RenderFileError::Serialize(e.to_string()))?;
    Ok(format!(
        "# Managed by `fort up`. Key names are owned by the doc that owns each section (R37; doc 06 §5).\n{body}"
    ))
}

/// `/etc/systemd/system/fortd.service` (design/11 §3.7.1). `TimeoutStopSec` is
/// `daemon.shutdown_timeout + 5 s`, so systemd never kills fortd inside its orderly shutdown
/// (R67, OPS-003).
pub fn fortd_service(cfg: &DaemonConfig) -> String {
    let stop = cfg
        .daemon
        .shutdown_timeout
        .get()
        .as_secs()
        .saturating_add(5);
    FORTD_SERVICE.replace("{timeout_stop}", &stop.to_string())
}

/// The sandbox properties of `fortd.service` that decide what `fortd` can open, read out of the
/// rendered unit: the readability probe applies exactly these, so it cannot drift from the unit.
pub fn fortd_sandbox(cfg: &DaemonConfig) -> Vec<(String, String)> {
    let unit = fortd_service(cfg);
    SANDBOX_KEYS
        .iter()
        .filter_map(|k| {
            let line = unit
                .lines()
                .find(|l| l.strip_prefix(*k).is_some_and(|r| r.starts_with('=')))?;
            let value = line[k.len() + 1..].to_owned();
            Some(((*k).to_owned(), value))
        })
        .collect()
}

/// The `fortd.service` keys the readability probe copies (what decides what `fortd` can open).
const SANDBOX_KEYS: [&str; 6] = [
    "SupplementaryGroups",
    "ProtectHome",
    "PrivateTmp",
    "ProtectSystem",
    "ReadOnlyPaths",
    "NoNewPrivileges",
];

/// `/etc/fort/firewall.nft` (design/11 §3.9) for `[toolhost].subnet` and `bridge_name`.
pub fn firewall_nft(cfg: &ToolhostConfig) -> Result<String, RenderFileError> {
    let subnet = subnet(&cfg.subnet).ok_or(RenderFileError::Invalid {
        key: "toolhost.subnet",
    })?;
    let b = &cfg.bridge_name;
    // The schema's rule (`ToolhostConfig::validate`): letters, digits and `-`, 1..=15 bytes.
    let ifname = |c: u8| c.is_ascii_alphanumeric() || c == b'-';
    if b.is_empty() || b.len() > 15 || !b.bytes().all(ifname) {
        return Err(RenderFileError::Invalid {
            key: "toolhost.bridge_name",
        });
    }
    Ok(FIREWALL
        .replace("{bridge}", b)
        .replace("{tools_subnet}", &subnet))
}

/// An IPv4 CIDR `/16..=/28` with no host bits set, normalised.
fn subnet(s: &str) -> Option<String> {
    let (addr, len) = s.split_once('/')?;
    let addr: Ipv4Addr = addr.parse().ok()?;
    let len: u32 = len.parse().ok()?;
    if !(16..=28).contains(&len) || u32::from(addr) & (u32::MAX >> len) != 0 {
        return None;
    }
    Some(format!("{addr}/{len}"))
}

/// `/etc/systemd/system/openshell-gateway.service` (design/11 §3.7.2).
pub const OPENSHELL_GATEWAY_SERVICE: &str = "\
[Unit]
Description=OpenShell gateway (managed by Fort)
Documentation=https://github.com/NVIDIA/OpenShell
Requires=docker.service
Wants=fortd.service network-online.target
After=network-online.target docker.service fortd.service time-sync.target

[Service]
Type=simple
User=openshell
Group=openshell
SupplementaryGroups=docker fort-icp
EnvironmentFile=/etc/fort/openshell-gateway.env
Environment=OPENSHELL_GATEWAY_CONFIG=/etc/openshell/gateway.toml
Environment=XDG_STATE_HOME=/var/lib
Environment=XDG_CONFIG_HOME=/var/lib/openshell/.config
ExecStartPre=/opt/openshell/current/bin/openshell-gateway config preflight
ExecStart=/opt/openshell/current/bin/openshell-gateway
Restart=always
RestartSec=5s
TimeoutStopSec=30
StateDirectory=openshell/gateway
StateDirectoryMode=0700
UMask=0077
LimitNOFILE=65536
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=full
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes

[Install]
WantedBy=multi-user.target
";

/// `/etc/systemd/system/fort-firewall.service` (design/11 §3.7.3).
pub const FORT_FIREWALL_SERVICE: &str = "\
[Unit]
Description=Fort host firewall rules
Before=fortd.service openshell-gateway.service
After=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/fort/firewall.nft
ExecStop=/usr/sbin/nft delete table inet fort

[Install]
WantedBy=multi-user.target
";

const FORTD_SERVICE: &str = "\
[Unit]
Description=Fort control plane (fortd)
Documentation=https://github.com/getfort/fort
Requires=docker.service fort-firewall.service
After=network-online.target docker.service fort-firewall.service
Wants=network-online.target
Before=openshell-gateway.service
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=notify
NotifyAccess=main
User=fort
Group=fort
SupplementaryGroups=docker fort-icp
ExecStart=/opt/fort/current/bin/fortd --config /etc/fort/fortd.toml
WatchdogSec=30
TimeoutStartSec=300
TimeoutStopSec={timeout_stop}
Restart=always
RestartSec=2s
RestartPreventExitStatus=78
RuntimeDirectory=fort
RuntimeDirectoryMode=0751
StateDirectory=fort
StateDirectoryMode=0750
UMask=0077
LimitNOFILE=65536
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ReadWritePaths=/var/lib/fort /run/fort
ReadOnlyPaths=/etc/fort /etc/openshell/jwt/public.pem /etc/openshell/jwt/kid /etc/openshell/tls/ca.pem
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
";

const FIREWALL: &str = "\
#!/usr/sbin/nft -f
# Managed by `fort up` (design/11 §3.9): Fort's own table only; nothing else on the host changes.
table inet fort
delete table inet fort
table inet fort {
  chain input {
    type filter hook input priority filter - 10; policy accept;
    # replies to connections the host opened (fortd -> tool containers): must come first
    ct state established,related accept
    # Fort-internal ports: loopback only
    iifname != \"lo\" tcp dport { 7444, 7417, 7449, 7450, 17670, 17671, 17672 } drop
    # tool containers may not reach any host service
    iifname \"{bridge}\" drop
  }
  chain forward {
    type filter hook forward priority filter - 10; policy accept;
    # tool containers may not reach cloud instance metadata / link-local
    iifname \"{bridge}\" ip daddr 169.254.0.0/16 drop
  }
  chain output {
    type filter hook output priority filter - 10; policy accept;
    # only fortd (uid fort) may open connections to tool containers
    ip daddr {tools_subnet} ct state new meta skuid != \"fort\" drop
  }
}
";

#[cfg(test)]
#[path = "render_files_tests.rs"]
mod tests;

//! Sections owned by design/03 §5: `[approvals]`, `[step_up]` (`[step_up.oidc]`) and `[slack]`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::Checker;
use crate::duration::ConfigDuration as D;

/// `[approvals]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ApprovalsConfig {
    /// Approval lifetime when the rule sets none, 1m..=`max_ttl`.
    pub default_ttl: D,
    /// Longest approval lifetime, ≤ 24h (APR-005).
    pub max_ttl: D,
    /// Lifetime of a once grant, 1m..=1h.
    pub grant_ttl_once: D,
    /// Lifetime of a run grant, 10m..=24h.
    pub run_grant_ttl: D,
    /// Uses of a run grant, 1..=10000.
    pub run_grant_max_uses: u32,
    /// Cooldown after a decline, 0..=24h (0 disables the ENF-018 cooldown).
    pub declined_cooldown: D,
    /// Pending approvals per agent, 1..=1000 (APR-007).
    pub max_pending_per_agent: u32,
    /// Pending approvals overall, ≥ per agent (APR-009).
    pub max_pending_total: u32,
    /// Approvals opened per agent per minute, 1..=600 (APR-010).
    pub open_rate_per_agent_per_min: u32,
    /// Open step-up challenges per principal, 1..=20.
    pub max_open_challenges_per_principal: u32,
    /// `BeginDecision` calls per principal per minute, 1..=120.
    pub begin_rate_per_principal_per_min: u32,
    /// Concurrent `WatchApprovals` streams, 1..=1024.
    pub max_watchers: u32,
    /// Expiry sweep cadence, 1s..=60s.
    pub sweep_interval: D,
    /// DM a linked Slack user when they start an OIDC step-up (design/03 §3.7).
    pub echo_step_up_to_slack: bool,
    /// The install-wide minimum of approvers per approval, 1..=5 (R114): an approval needs
    /// this or its rule's `ask.quorum`, whichever is larger; `fort-probe` always needs 1.
    pub required_approvals: u8,
    /// `[approvals.render]`.
    pub render: ApprovalsRender,
}

/// `[approvals.render]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ApprovalsRender {
    /// Largest rendered argument text in the API, 1024..=262144.
    pub api_max_bytes: u64,
}

impl Default for ApprovalsRender {
    fn default() -> Self {
        Self {
            api_max_bytes: 16_384,
        }
    }
}

impl Default for ApprovalsConfig {
    fn default() -> Self {
        Self {
            default_ttl: D::from_mins(15),
            max_ttl: D::from_hours(24),
            grant_ttl_once: D::from_mins(10),
            run_grant_ttl: D::from_hours(8),
            run_grant_max_uses: 100,
            declined_cooldown: D::from_mins(15),
            max_pending_per_agent: 20,
            max_pending_total: 500,
            open_rate_per_agent_per_min: 10,
            max_open_challenges_per_principal: 3,
            begin_rate_per_principal_per_min: 10,
            max_watchers: 64,
            sweep_interval: D::from_secs(5),
            echo_step_up_to_slack: true,
            required_approvals: 1,
            render: ApprovalsRender::default(),
        }
    }
}

impl ApprovalsConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        self.validate_caps(c);
        c.dur(
            "approvals.default_ttl",
            self.default_ttl,
            D::from_mins(1),
            self.max_ttl,
        );
        c.at_most("approvals.max_ttl", self.max_ttl, D::from_hours(24));
        let (h1, h24) = (D::from_hours(1), D::from_hours(24));
        c.dur(
            "approvals.grant_ttl_once",
            self.grant_ttl_once,
            D::from_mins(1),
            h1,
        );
        c.dur(
            "approvals.run_grant_ttl",
            self.run_grant_ttl,
            D::from_mins(10),
            h24,
        );
        c.range(
            "approvals.run_grant_max_uses",
            self.run_grant_max_uses,
            1,
            10_000,
        );
        c.dur(
            "approvals.declined_cooldown",
            self.declined_cooldown,
            D::from_secs(0),
            h24,
        );
    }

    fn validate_caps(&self, c: &mut Checker) {
        c.range(
            "approvals.max_pending_per_agent",
            self.max_pending_per_agent,
            1,
            1000,
        );
        c.at_least(
            "approvals.max_pending_total",
            self.max_pending_total,
            self.max_pending_per_agent,
        );
        c.range(
            "approvals.open_rate_per_agent_per_min",
            self.open_rate_per_agent_per_min,
            1,
            600,
        );
        c.range(
            "approvals.max_open_challenges_per_principal",
            self.max_open_challenges_per_principal,
            1,
            20,
        );
        c.range(
            "approvals.begin_rate_per_principal_per_min",
            self.begin_rate_per_principal_per_min,
            1,
            120,
        );
        c.range("approvals.max_watchers", self.max_watchers, 1, 1024);
        c.dur(
            "approvals.sweep_interval",
            self.sweep_interval,
            D::from_secs(1),
            D::from_secs(60),
        );
        c.range(
            "approvals.required_approvals",
            self.required_approvals,
            1,
            5,
        );
        c.range(
            "approvals.render.api_max_bytes",
            self.render.api_max_bytes,
            1024,
            262_144,
        );
    }
}

/// `[step_up]`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct StepUpConfig {
    /// `[step_up.oidc]`.
    pub oidc: StepUpOidc,
    /// `[step_up.apply]`.
    pub apply: StepUpApply,
}

/// `[step_up.apply]`: how long an apply step-up counts (design/03 §3.18, AUTH-019).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct StepUpApply {
    /// How long a completed `APPLY` proof may be used by `ApplyBundle`, 30s..=15m.
    pub proof_ttl: D,
    /// How long a completed `PREAPPROVE` may be used by a service account, 1h..=7d.
    pub preapproval_ttl: D,
}

impl Default for StepUpApply {
    fn default() -> Self {
        Self {
            proof_ttl: D::from_secs(300),
            preapproval_ttl: D::from_secs(24 * 3600),
        }
    }
}

/// `[step_up.oidc]`: the OIDC device-flow step-up (design/03 §3.5).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct StepUpOidc {
    /// Device-grant client; unset means the default issuer's `client_id`.
    pub client_id: Option<String>,
    /// Oldest accepted `auth_time`, 10s..=120s (APR-001 ceiling).
    pub auth_max_age: D,
    /// Send a nonce.
    pub send_nonce: bool,
    /// Require the IdP to echo it; only if the IdP does (doctor checks).
    pub require_nonce: bool,
    /// `acr_values` to request, space-separated.
    pub acr_values: String,
    /// Accepted `acr` values; empty accepts any.
    pub required_acr: Vec<String>,
    /// Extra device-authorization parameters; never `client_id`, `scope` or `nonce`.
    pub extra_params: BTreeMap<String, String>,
    /// File holding the device-grant client's secret (0600), for an `IdP` whose token endpoint
    /// requires one (Google); unset sends none.
    pub client_secret_path: Option<PathBuf>,
    /// Longest challenge, 60s..=900s.
    pub challenge_max_ttl: D,
    /// Shortest IdP poll interval, ≥ 1s.
    pub min_poll_interval: D,
    /// Per IdP request, 1s..=30s.
    pub http_timeout: D,
}

impl Default for StepUpOidc {
    fn default() -> Self {
        Self {
            client_id: None,
            auth_max_age: D::from_secs(120),
            send_nonce: true,
            require_nonce: false,
            acr_values: String::new(),
            required_acr: Vec::new(),
            extra_params: BTreeMap::new(),
            client_secret_path: None,
            challenge_max_ttl: D::from_secs(600),
            min_poll_interval: D::from_secs(5),
            http_timeout: D::from_secs(10),
        }
    }
}

impl StepUpConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        c.dur(
            "step_up.apply.proof_ttl",
            self.apply.proof_ttl,
            D::from_secs(30),
            D::from_secs(900),
        );
        c.dur(
            "step_up.apply.preapproval_ttl",
            self.apply.preapproval_ttl,
            D::from_secs(3600),
            D::from_secs(7 * 24 * 3600),
        );
        let o = &self.oidc;
        if let Some(id) = &o.client_id {
            c.non_empty("step_up.oidc.client_id", id);
        }
        c.dur(
            "step_up.oidc.auth_max_age",
            o.auth_max_age,
            D::from_secs(10),
            D::from_secs(120),
        );
        if let Some(p) = &o.client_secret_path {
            c.absolute("step_up.oidc.client_secret_path", p);
        }
        for k in o.extra_params.keys() {
            c.require(
                !crate::auth::is_reserved_param(k),
                "step_up.oidc.extra_params",
                format!("`{k}` is set by Fort and may not be overridden"),
            );
        }
        c.dur(
            "step_up.oidc.challenge_max_ttl",
            o.challenge_max_ttl,
            D::from_secs(60),
            D::from_secs(900),
        );
        c.at_least(
            "step_up.oidc.min_poll_interval",
            o.min_poll_interval,
            D::from_secs(1),
        );
        c.require(
            o.min_poll_interval < o.challenge_max_ttl,
            "step_up.oidc.min_poll_interval",
            "must be below step_up.oidc.challenge_max_ttl",
        );
        c.dur(
            "step_up.oidc.http_timeout",
            o.http_timeout,
            D::from_secs(1),
            D::from_secs(30),
        );
    }
}

/// `[slack]`: the Socket Mode notifier (design/03 §3.7).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SlackConfig {
    /// Run the notifier.
    pub enabled: bool,
    /// Slack app id; required when enabled.
    pub app_id: Option<String>,
    /// Workspace id; required when enabled.
    pub team_id: Option<String>,
    /// App-level token file, 0600 `fort` (SEC-001, SEC-005).
    pub app_token_path: PathBuf,
    /// Bot token file, 0600 `fort`.
    pub bot_token_path: PathBuf,
    /// Action MAC key: 32 bytes, 0600 (APR-013).
    pub action_key_path: PathBuf,
    /// Channel id for cards; required when enabled.
    pub default_channel: Option<String>,
    /// Project → channel id.
    pub channels: BTreeMap<String, String>,
    /// Confirm dialog on approve buttons.
    pub confirm_dialog: bool,
    /// Let guest accounts press buttons; must be `false` (APR-013: approvers are non-guest
    /// users).
    pub allow_guests: bool,
    /// Largest rendered argument text, 200..=2900.
    pub render_max_chars: u32,
    /// Messages per channel per second, 1..=5.
    pub rate_per_channel_per_sec: u32,
    /// Outgoing queue, ≥ 10.
    pub queue_capacity: u64,
    /// Per Slack API call, 1s..=10s.
    pub api_timeout: D,
}

impl Default for SlackConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            app_id: None,
            team_id: None,
            app_token_path: "/etc/fort/secrets/slack.app_token".into(),
            bot_token_path: "/etc/fort/secrets/slack.bot_token".into(),
            action_key_path: "${keys_dir}/slack-action.key".into(),
            default_channel: None,
            channels: BTreeMap::new(),
            confirm_dialog: true,
            allow_guests: false,
            render_max_chars: 2500,
            rate_per_channel_per_sec: 1,
            queue_capacity: 1000,
            api_timeout: D::from_secs(5),
        }
    }
}

impl SlackConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        if self.enabled {
            for (key, v) in [
                ("slack.app_id", &self.app_id),
                ("slack.team_id", &self.team_id),
                ("slack.default_channel", &self.default_channel),
            ] {
                c.require(
                    v.as_deref().is_some_and(|s| !s.trim().is_empty()),
                    key,
                    "required when slack.enabled",
                );
            }
        }
        c.require(
            !self.allow_guests,
            "slack.allow_guests",
            "must be false: Slack approvers are non-guest users (APR-013)",
        );
        c.absolute("slack.app_token_path", &self.app_token_path);
        c.absolute("slack.bot_token_path", &self.bot_token_path);
        c.absolute("slack.action_key_path", &self.action_key_path);
        c.range("slack.render_max_chars", self.render_max_chars, 200, 2900);
        c.range(
            "slack.rate_per_channel_per_sec",
            self.rate_per_channel_per_sec,
            1,
            5,
        );
        c.at_least("slack.queue_capacity", self.queue_capacity, 10);
        c.dur(
            "slack.api_timeout",
            self.api_timeout,
            D::from_secs(1),
            D::from_secs(10),
        );
    }
}

#[cfg(test)]
#[path = "step_up_apply_tests.rs"]
mod step_up_apply_tests;

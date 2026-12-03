//! `[auth]` and `[[auth.oidc.issuers]]`, owned by design/05 §2.2 and §5.

use std::collections::{BTreeMap, BTreeSet};

use fort_core::identity::{IssuerName, IssuerUrl};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::Checker;
use crate::duration::ConfigDuration as D;

/// `[auth]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// Optional local-human configuration; no provider is available in this foundation.
    pub local: AuthLocal,
    /// Clock skew accepted on OIDC tokens, 0..=300s.
    pub clock_skew: D,
    /// Reject OIDC tokens whose `exp - iat` is longer, 5m..=7d.
    pub max_token_lifetime: D,
    /// Failed authentications per peer address per minute before a 60 s lockout, 5..=1000.
    pub failed_auth_limit: u32,
    /// Oldest cached groups a Slack press may use, 1h..=30d (design/05 §3.6).
    pub slack_group_max_age: D,
    /// Last-admin protection window, 1d..=365d (design/05 §3.8).
    pub last_admin_group_seen_within: D,
    /// `[auth.oidc]`.
    pub oidc: AuthOidc,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            local: AuthLocal::default(),
            clock_skew: D::from_secs(60),
            max_token_lifetime: D::from_hours(24),
            failed_auth_limit: 30,
            slack_group_max_age: D::from_days(7),
            last_admin_group_seen_within: D::from_days(30),
            oidc: AuthOidc::default(),
        }
    }
}

/// `[auth.oidc]`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AuthOidc {
    /// 0..=4 issuers; none disables OIDC (local tokens and break-glass only).
    pub issuers: Vec<OidcIssuer>,
}

/// Which token the CLI presents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Bearer {
    /// The ID token (\[decision\]).
    IdToken,
    /// The access token.
    AccessToken,
}

/// One `[[auth.oidc.issuers]]` entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OidcIssuer {
    /// Config handle (`^[a-z][a-z0-9-]{0,31}$`), unique.
    pub name: String,
    /// Exact `iss` value; `https` (or loopback `http` with `allow_insecure_http`).
    pub issuer: String,
    /// Public client with the device grant enabled.
    pub client_id: String,
    /// Expected `aud`; unset means `client_id`.
    #[serde(default)]
    pub audience: Option<String>,
    /// Which token is the bearer.
    #[serde(default = "d_bearer")]
    pub bearer: Bearer,
    /// Claim holding groups, 1..=64 chars.
    #[serde(default = "d_groups_claim")]
    pub groups_claim: String,
    /// Display-only claim; never used for authorisation.
    #[serde(default = "d_display_claim")]
    pub display_claim: String,
    /// Requested scopes; must contain `openid`.
    #[serde(default = "d_scopes")]
    pub scopes: Vec<String>,
    /// If non-empty, users must carry ≥ 1 of these groups; ≤ 32.
    #[serde(default)]
    pub required_groups: Vec<String>,
    /// The default issuer; exactly one when any are configured.
    #[serde(default)]
    pub default: bool,
    /// Extra step-up device-authorization parameters (string values).
    #[serde(default = "d_step_up_params")]
    pub step_up_params: BTreeMap<String, String>,
    /// Superseded by `step_up_freshness`: `auth_time` freshness always requires `auth_time`
    /// (APR-001) and `device_code` freshness never does. Accepted only when it agrees.
    #[serde(default)]
    pub require_auth_time: Option<bool>,
    /// What makes a step-up fresh at this IdP (design/03 §3.6).
    #[serde(default)]
    pub step_up_freshness: StepUpFreshness,
    /// The step-up device client for this issuer (design/03 §3.5, SPA-326); unset:
    /// `step_up.oidc.client_id` for the default issuer, else this issuer's `client_id`.
    #[serde(default)]
    pub step_up_client_id: Option<String>,
    /// File holding this issuer's step-up client secret (absolute, 0600, read once at start-up),
    /// for an IdP whose token endpoint requires one (SPA-456); unset: the global
    /// `step_up.oidc.client_secret_path` if this issuer's step-up client is the global one, else none.
    #[serde(default)]
    pub step_up_client_secret_path: Option<std::path::PathBuf>,
    /// JWKS refresh, 5m..=24h.
    #[serde(default = "d_jwks_refresh")]
    pub jwks_refresh: D,
    /// Use the last good JWKS this long after the last successful fetch, 1m..=7d and at least
    /// 4 × `http_timeout`.
    #[serde(default = "d_jwks_max_stale")]
    pub jwks_max_stale: D,
    /// Per IdP request, 1s..=30s.
    #[serde(default = "d_http_timeout")]
    pub http_timeout: D,
    /// Plain `http` for an issuer on 127.0.0.1/localhost, development only.
    #[serde(default)]
    pub allow_insecure_http: bool,
}

/// What proves a step-up sign-in fresh (owner decision 2026-10-23, after M0 found that
/// Keycloak and Google never force a new sign-in and Google sends no `auth_time`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepUpFreshness {
    /// Completing this challenge's device code, which only fortd holds, is the fresh act;
    /// `auth_time` is optional but never in the future.
    #[default]
    DeviceCode,
    /// `auth_time` is required and at most `step_up.oidc.auth_max_age` old.
    AuthTime,
}

fn d_bearer() -> Bearer {
    Bearer::IdToken
}
fn d_groups_claim() -> String {
    "groups".into()
}
fn d_display_claim() -> String {
    "email".into()
}
fn d_scopes() -> Vec<String> {
    ["openid", "profile", "email", "offline_access"]
        .map(String::from)
        .to_vec()
}
fn d_step_up_params() -> BTreeMap<String, String> {
    BTreeMap::from([("max_age".to_owned(), "0".to_owned())])
}
fn d_jwks_refresh() -> D {
    D::from_mins(15)
}
fn d_jwks_max_stale() -> D {
    D::from_hours(24)
}
fn d_http_timeout() -> D {
    D::from_secs(10)
}

impl OidcIssuer {
    /// The expected `aud`: `audience`, else `client_id`.
    pub fn audience(&self) -> &str {
        self.audience.as_deref().unwrap_or(&self.client_id)
    }
}

/// `scheme://host[:port]…` → host, for the loopback test.
/// No userinfo, whitespace or control characters; a DNS name, an IPv4 address or a bracketed
/// IPv6 address; an optional decimal port 1..=65535.
fn url_host(url: &str, scheme: &str) -> Option<String> {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let rest = url.strip_prefix(scheme)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        h.parse::<std::net::Ipv6Addr>().ok()?;
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        (h, port)
    } else {
        let (h, port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let name_ok = h
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'));
        (name_ok.then_some(h)?, port)
    };
    let port_ok = port.is_none_or(|p| {
        p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n != 0)
    });
    (!host.is_empty() && port_ok).then(|| host.to_ascii_lowercase())
}

/// Device-authorization parameters Fort sets itself; neither `step_up.oidc.extra_params` nor
/// an issuer's `step_up_params` may override them (compared case-insensitively).
pub(crate) fn is_reserved_param(k: &str) -> bool {
    ["client_id", "scope", "nonce"]
        .iter()
        .any(|r| r.eq_ignore_ascii_case(k.trim()))
}

fn issuer_url_ok(i: &OidcIssuer) -> bool {
    if i.issuer.parse::<IssuerUrl>().is_err() {
        return false;
    }
    if url_host(&i.issuer, "https://").is_some() {
        return true;
    }
    i.allow_insecure_http
        && url_host(&i.issuer, "http://")
            .is_some_and(|h| matches!(h.as_str(), "127.0.0.1" | "localhost" | "::1"))
}

impl AuthConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        self.local.validate(c);
        c.dur(
            "auth.clock_skew",
            self.clock_skew,
            D::from_secs(0),
            D::from_secs(300),
        );
        let lifetime = "auth.max_token_lifetime";
        c.dur(
            lifetime,
            self.max_token_lifetime,
            D::from_mins(5),
            D::from_days(7),
        );
        c.range("auth.failed_auth_limit", self.failed_auth_limit, 5, 1000);
        let slack = "auth.slack_group_max_age";
        c.dur(
            slack,
            self.slack_group_max_age,
            D::from_hours(1),
            D::from_days(30),
        );
        let admin = "auth.last_admin_group_seen_within";
        c.dur(
            admin,
            self.last_admin_group_seen_within,
            D::from_days(1),
            D::from_days(365),
        );
        let issuers = &self.oidc.issuers;
        c.at_most("auth.oidc.issuers", issuers.len(), 4);
        let mut names = BTreeSet::new();
        for i in issuers {
            c.require(
                names.insert(i.name.as_str()),
                "auth.oidc.issuers",
                format!("issuer name {:?} is not unique", i.name),
            );
            validate_issuer(i, c);
        }
        let defaults = issuers.iter().filter(|i| i.default).count();
        c.require(
            issuers.is_empty() || defaults == 1,
            "auth.oidc.issuers",
            format!("exactly one issuer must set default = true (found {defaults})"),
        );
    }
}

fn validate_issuer(i: &OidcIssuer, c: &mut Checker) {
    // An invalid name is shown quoted, so it can never forge extra lines in the report.
    let label = if i.name.parse::<IssuerName>().is_ok() {
        i.name.clone()
    } else {
        format!("{:?}", i.name)
    };
    let key = |k: &str| format!("auth.oidc.issuers[{label}].{k}");
    c.require(
        i.name.parse::<IssuerName>().is_ok(),
        &key("name"),
        "must match ^[a-z][a-z0-9-]{0,31}$",
    );
    c.require(
        issuer_url_ok(i),
        &key("issuer"),
        "must be an https URL (http only for a loopback issuer with allow_insecure_http)",
    );
    c.require(
        !i.allow_insecure_http || c.ctx.dev,
        &key("allow_insecure_http"),
        "true is accepted only with FORT_DEV=1 (development issuers on loopback)",
    );
    for k in i.step_up_params.keys() {
        c.require(
            !is_reserved_param(k),
            &key("step_up_params"),
            format!("`{k}` is set by Fort and may not be overridden"),
        );
    }
    let agrees = !matches!(
        (i.require_auth_time, i.step_up_freshness),
        (Some(true), StepUpFreshness::DeviceCode) | (Some(false), StepUpFreshness::AuthTime)
    );
    c.require(
        agrees,
        &key("require_auth_time"),
        "has no effect: step_up_freshness decides (auth_time requires it, device_code does not)",
    );
    c.non_empty(&key("client_id"), &i.client_id);
    if let Some(s) = &i.step_up_client_id {
        c.non_empty(&key("step_up_client_id"), s);
    }
    if let Some(p) = &i.step_up_client_secret_path {
        c.absolute(&key("step_up_client_secret_path"), p);
    }
    if let Some(a) = &i.audience {
        c.non_empty(&key("audience"), a);
    }
    c.range(&key("groups_claim"), i.groups_claim.chars().count(), 1, 64);
    c.require(
        i.scopes.iter().any(|s| s == "openid"),
        &key("scopes"),
        "must contain openid",
    );
    c.at_most(&key("required_groups"), i.required_groups.len(), 32);
    validate_idp_timing(i, c, &key);
}

/// JWKS refresh, staleness and the IdP request timeout.
fn validate_idp_timing(i: &OidcIssuer, c: &mut Checker, key: &dyn Fn(&str) -> String) {
    c.dur(
        &key("jwks_refresh"),
        i.jwks_refresh,
        D::from_mins(5),
        D::from_hours(24),
    );
    // Keys age out `jwks_max_stale` after the last successful fetch (design/05 §3.2), so it
    // must outlive a refresh: discovery and JWKS fetches of up to `http_timeout` each, retried.
    c.dur(
        &key("jwks_max_stale"),
        i.jwks_max_stale,
        D::from_mins(1),
        D::from_days(7),
    );
    c.require(
        i.jwks_max_stale.get() >= i.http_timeout.get().saturating_mul(4),
        &key("jwks_max_stale"),
        format!("must be at least 4 × http_timeout ({})", i.http_timeout),
    );
    c.dur(
        &key("http_timeout"),
        i.http_timeout,
        D::from_secs(1),
        D::from_secs(30),
    );
}

/// `[auth.local]`: optional local human accounts (design/18, AUTH-014…018). Off by default; with
/// it off nothing local is loaded. The limits bound every sign-in, setup and password change
/// before any password is hashed (AUTH-018).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AuthLocal {
    /// Explicit opt-in. Needs `console.enabled`: local people sign in only at the console.
    pub enabled: bool,
    /// Attempts per account per minute, 1..=100.
    pub account_attempts_per_minute: u32,
    /// Attempts per source address (IPv6 by /64) per minute, 1..=1000.
    pub source_attempts_per_minute: u32,
    /// How long a budget that ran out stays closed, 10s..=1h.
    pub cooldown: D,
    /// Password hashes running at once, shared with local-token verification, 1..=64.
    pub max_concurrent_hashes: u32,
    /// Longest wait for a hashing slot before refusing as busy, 100ms..=30s.
    pub hash_queue_timeout: D,
}

impl Default for AuthLocal {
    fn default() -> Self {
        Self {
            enabled: false,
            account_attempts_per_minute: 5,
            source_attempts_per_minute: 30,
            cooldown: D::from_secs(60),
            max_concurrent_hashes: 4,
            hash_queue_timeout: D::from_secs(2),
        }
    }
}

impl AuthLocal {
    fn validate(&self, c: &mut Checker) {
        c.range(
            "auth.local.account_attempts_per_minute",
            self.account_attempts_per_minute,
            1,
            100,
        );
        c.range(
            "auth.local.source_attempts_per_minute",
            self.source_attempts_per_minute,
            1,
            1000,
        );
        c.dur(
            "auth.local.cooldown",
            self.cooldown,
            D::from_secs(10),
            D::from_hours(1),
        );
        c.range(
            "auth.local.max_concurrent_hashes",
            self.max_concurrent_hashes,
            1,
            64,
        );
        c.dur(
            "auth.local.hash_queue_timeout",
            self.hash_queue_timeout,
            D::from_millis(100),
            D::from_secs(30),
        );
    }
}

//! Typed OIDC settings from `[auth]` (design/05 §2.2, §5). `fort-config` has already checked
//! ranges, uniqueness and URL schemes; this only converts the values to typed ids.

use std::time::Duration;

use fort_config::auth::AuthConfig;
use fort_core::identity::{IssuerName, IssuerUrl};

/// The settings the OIDC authenticator uses.
#[derive(Clone, Debug)]
pub struct OidcSettings {
    /// Clock skew accepted on `exp`, `nbf` and `iat`.
    pub clock_skew: Duration,
    /// Longest accepted `exp − iat`.
    pub max_token_lifetime: Duration,
    /// One entry per configured issuer.
    pub issuers: Vec<IssuerSettings>,
}

/// One `[[auth.oidc.issuers]]` entry.
#[derive(Clone, Debug)]
pub struct IssuerSettings {
    /// The config handle.
    pub name: IssuerName,
    /// The exact `iss` value.
    pub issuer: IssuerUrl,
    /// The public client id (`azp` when `aud` has several values).
    pub client_id: String,
    /// The expected `aud`.
    pub audience: String,
    /// The operator console's separate IdP client, also accepted as an audience when it is a
    /// token's only `aud` (design/17 §3.1). Set by fort-console's `console_audience`; `None`
    /// otherwise.
    pub console_client_id: Option<String>,
    /// The claim holding groups.
    pub groups_claim: String,
    /// The display-only claim.
    pub display_claim: String,
    /// At least one of these groups is required, if any are listed.
    pub required_groups: Vec<String>,
    /// JWKS refresh interval.
    pub jwks_refresh: Duration,
    /// How long the last good JWKS is used after refresh failures.
    pub jwks_max_stale: Duration,
    /// Connect and total timeout of one IdP request.
    pub http_timeout: Duration,
    /// Plain `http` to a loopback issuer (development only).
    pub allow_insecure_http: bool,
}

/// A configured value `fort-config` should have refused.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum OidcConfigError {
    /// An issuer name or URL is not a valid id.
    #[error("issuer {0:?}: invalid name or URL")]
    InvalidIssuer(String),
    /// `jwks_max_stale` is under [`MIN_JWKS_MAX_STALE`] or four times `http_timeout`: keys would
    /// age out between two refreshes of a healthy IdP, so OIDC would be refused part of the time.
    #[error("issuer {0:?}: jwks_max_stale must be at least 1 min and 4 × http_timeout")]
    StaleLimitTooShort(String),
    /// The IdP HTTP client could not be built.
    #[error("issuer {0:?}: HTTP client: {1}")]
    HttpClient(String, String),
    /// A step-up parameter is set twice with different values (in `acr_values`,
    /// `step_up.oidc.extra_params` and the issuer's `step_up_params`), or names one Fort sets.
    #[error("issuer {0:?}: step-up parameter {1:?} conflicts")]
    StepUpParamConflict(String, String),
    /// A step-up client secret file cannot be used: `step_up.oidc.client_secret_path` or an
    /// issuer's own `step_up_client_secret_path` (SPA-456). The first field names the file; the
    /// message never holds the secret.
    #[error("step-up client secret {0:?}: {1}")]
    StepUpClientSecret(String, String),
}

/// The shortest `jwks_max_stale` accepted (it must also be at least 4 × `http_timeout`): keys
/// are refused once the last successful fetch is older (design/05 §3.2, A-12), so it needs room
/// for a refresh wait plus a fetch of up to 2 × `http_timeout` (discovery, then JWKS).
pub const MIN_JWKS_MAX_STALE: Duration = Duration::from_mins(1);

impl OidcSettings {
    /// Converts `[auth]`; fails only on values `fort-config` should already have refused.
    pub fn from_config(c: &AuthConfig) -> Result<Self, OidcConfigError> {
        let issuers = c
            .oidc
            .issuers
            .iter()
            .map(|i| {
                let bad = || OidcConfigError::InvalidIssuer(i.name.clone());
                let stale = i.jwks_max_stale.get();
                if stale < MIN_JWKS_MAX_STALE || stale < i.http_timeout.get().saturating_mul(4) {
                    return Err(OidcConfigError::StaleLimitTooShort(i.name.clone()));
                }
                Ok(IssuerSettings {
                    name: IssuerName::new(i.name.clone()).map_err(|_| bad())?,
                    issuer: IssuerUrl::new(i.issuer.clone()).map_err(|_| bad())?,
                    client_id: i.client_id.clone(),
                    audience: i.audience.clone().unwrap_or_else(|| i.client_id.clone()),
                    console_client_id: None,
                    groups_claim: i.groups_claim.clone(),
                    display_claim: i.display_claim.clone(),
                    required_groups: i.required_groups.clone(),
                    jwks_refresh: i.jwks_refresh.get(),
                    jwks_max_stale: i.jwks_max_stale.get(),
                    http_timeout: i.http_timeout.get(),
                    allow_insecure_http: i.allow_insecure_http,
                })
            })
            .collect::<Result<_, OidcConfigError>>()?;
        Ok(Self {
            clock_skew: c.clock_skew.get(),
            max_token_lifetime: c.max_token_lifetime.get(),
            issuers,
        })
    }
}

/// A loopback issuer `corp` at `issuer` with the documented defaults, for unit tests.
#[cfg(test)]
pub(crate) fn test_issuer(issuer: &str) -> IssuerSettings {
    IssuerSettings {
        name: IssuerName::new("corp").unwrap(),
        issuer: IssuerUrl::new(issuer).unwrap(),
        client_id: "fort".into(),
        audience: "fort".into(),
        console_client_id: None,
        groups_claim: "groups".into(),
        display_claim: "email".into(),
        required_groups: vec![],
        jwks_refresh: Duration::from_mins(15),
        jwks_max_stale: Duration::from_hours(24),
        http_timeout: Duration::from_secs(5),
        allow_insecure_http: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_006_stale_limit_under_one_minute_is_refused() {
        // contract: AUTH-006
        let config = |stale: &str| -> AuthConfig {
            let issuer = serde_json::json!({"name": "corp", "issuer": "https://idp.example",
                "client_id": "fort", "jwks_max_stale": stale});
            let mut c = AuthConfig::default();
            c.oidc.issuers.push(serde_json::from_value(issuer).unwrap());
            c
        };
        for short in ["0s", "59s"] {
            let got = OidcSettings::from_config(&config(short));
            assert_eq!(
                got.unwrap_err(),
                OidcConfigError::StaleLimitTooShort("corp".into())
            );
        }
        let mut slow = config("1m");
        slow.oidc.issuers[0].http_timeout = fort_config::ConfigDuration::from_secs(20);
        let got = OidcSettings::from_config(&slow);
        assert_eq!(
            got.unwrap_err(),
            OidcConfigError::StaleLimitTooShort("corp".into())
        );
        let ok = OidcSettings::from_config(&config("1m")).unwrap();
        assert_eq!(ok.issuers[0].jwks_max_stale, MIN_JWKS_MAX_STALE);
        assert_eq!(
            ok.issuers[0].audience, "fort",
            "audience defaults to client_id"
        );
    }
}

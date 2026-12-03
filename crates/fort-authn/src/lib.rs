//! Human authentication: OIDC token validation, local service-account tokens, the admin socket,
//! step-up (the core `OidcStepUp` implementation and the Slack verifier), Slack identity links
//! and the CLI's credential cache (design/05 §2; module layout design/05 §6).
//!
//! [`oidc::OidcAuthenticator`] validates OIDC bearer tokens (M07a1); [`client`] is the CLI's
//! sign-in side (M07f); [`OidcDeviceFlow`], [`SlackVerifier`] and [`SlackLinks`] are the
//! step-up and Slack link (M07c). [`LocalTokens`] verifies and issues service-account tokens,
//! [`AdminPeers`] checks admin-socket peers, [`Authenticators`] routes each request and applies
//! the failed-authentication limit, and [`bootstrap`] creates the bootstrap admin (M07b).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bootstrap;
pub mod client;
pub mod config;
pub mod local;
pub mod oidc;
pub mod peercred;
pub mod principal;
pub mod ratelimit;
pub mod slack_link;
pub mod stepup;
pub mod tokens;

pub use config::{IssuerSettings, OidcConfigError, OidcSettings};
pub use oidc::OidcAuthenticator;
pub use peercred::AdminPeers;
pub use principal::{Authenticator, AuthnError, BearerToken, RequestCredentials, parse_bearer};
pub use ratelimit::{Authenticators, FailureLimiter};
pub use slack_link::{LinkCode, LinkError, SlackLinker, SlackLinks};
pub use stepup::{OidcDeviceFlow, SlackInteraction, SlackVerifier, challenge_expires_at};
pub use tokens::{HashWorkers, LocalTokens};

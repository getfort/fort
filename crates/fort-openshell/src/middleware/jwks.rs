//! The gateway JWKS cross-check (design/02 §2.4, §15; SPA-339). The gate verifies extension JWTs
//! against the key files only; this fetches the gateway's `/.well-known/jwks.json` over TLS with the
//! gateway CA as the only trust root and compares `{kid, x}` with those files.
//!
//! It only compares. A check takes `&KeySet` through [`Keys::get`] and returns an outcome: nothing
//! here reaches [`Keys::reload`], so a fetched key is never trusted (ENF-014) and no outcome
//! changes a decision (ENF-011). A key set that differs sets a health signal; an endpoint that
//! cannot be checked sets none (it is counted and logged).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use fort_config::gate::GateJwt;
use fort_core::TimestampMs;
use fort_core::clock::Clock;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio_util::sync::CancellationToken;

use super::jwks_fetch::{self, Dial, TcpDial};
use super::keys::{Keys, Listed};

/// What one check found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JwksOutcome {
    /// The JWKS agrees with the key files.
    Match,
    /// The JWKS lists a key set that differs from the key files.
    Mismatch,
    /// The JWKS could not be fetched or read: nothing was compared.
    Unavailable,
}

/// Why a [`JwksCheck`] could not be built.
#[derive(Debug, thiserror::Error)]
pub enum JwksError {
    /// The JWKS URL is not an `https` URL with a host.
    #[error("jwks url: not an https URL with a host")]
    Url,
    /// The gateway CA could not be read or holds no usable certificate.
    #[error("gateway CA {path}: {detail}")]
    Ca {
        /// The file.
        path: String,
        /// What was wrong (never the file's contents).
        detail: &'static str,
    },
    /// The TLS server name is not valid.
    #[error("jwks tls server name: not valid")]
    ServerName,
}

/// What one check connects to: the gateway's JWKS URL, the gateway CA as the only trust root, the
/// TLS server name and one overall timeout (connect, handshake, request and body together).
#[derive(Clone)]
pub struct JwksCheck {
    pub(super) url: hyper::Uri,
    pub(super) tls: Arc<rustls::ClientConfig>,
    pub(super) server_name: rustls::pki_types::ServerName<'static>,
    pub(super) timeout: Duration,
    pub(super) dial: Arc<dyn Dial>,
}

impl std::fmt::Debug for JwksCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwksCheck")
            .field("url", &self.url)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl JwksCheck {
    /// Reads `ca_cert` now: a missing or invalid CA, or a URL that is not `https`, is an error
    /// here, so fortd refuses to start rather than never checking.
    pub fn new(
        url: &str,
        ca_cert: &Path,
        server_name: &str,
        timeout: Duration,
    ) -> Result<Self, JwksError> {
        let url: hyper::Uri = url.parse().map_err(|_| JwksError::Url)?;
        let (host, port) = jwks_fetch::dial_target(&url).ok_or(JwksError::Url)?;
        let ca = |detail| JwksError::Ca {
            path: ca_cert.display().to_string(),
            detail,
        };
        let pem = std::fs::read(ca_cert).map_err(|_| ca("cannot be read"))?;
        let mut roots = rustls::RootCertStore::empty();
        let mut found = false;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|_| ca("is not valid PEM"))?;
            roots
                .add(cert)
                .map_err(|_| ca("holds an unusable certificate"))?;
            found = true;
        }
        if !found {
            return Err(ca("holds no certificate"));
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| ca("cannot start TLS"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(server_name.to_owned())
            .map_err(|_| JwksError::ServerName)?;
        Ok(Self {
            url,
            tls: Arc::new(tls),
            server_name,
            timeout,
            dial: Arc::new(TcpDial { host, port }),
        })
    }

    /// The check of a gateway at `endpoint` (its base URL, such as `https://127.0.0.1:17670`): the
    /// JWKS is at `/.well-known/jwks.json` under it, and this is the only place that address is
    /// derived, with the timeout `jwt.jwks_check_timeout_ms` names. How fortd builds it.
    pub fn for_gateway(
        jwt: &GateJwt,
        endpoint: &str,
        ca_cert: &Path,
        server_name: &str,
    ) -> Result<Self, JwksError> {
        let url = format!("{}/.well-known/jwks.json", endpoint.trim_end_matches('/'));
        Self::from_config(jwt, &url, ca_cert, server_name)
    }

    /// The JWKS URL this check fetches.
    pub fn url(&self) -> String {
        self.url.to_string()
    }

    /// The host (an IPv6 literal without brackets) and port the real TCP dialer connects to; a
    /// check given a test dialer still names where it would dial.
    pub fn dial_target(&self) -> (String, u16) {
        jwks_fetch::dial_target(&self.url).unwrap_or_default()
    }

    /// As [`Self::new`], with the timeout `jwt.jwks_check_timeout_ms` names.
    pub fn from_config(
        jwt: &GateJwt,
        url: &str,
        ca_cert: &Path,
        server_name: &str,
    ) -> Result<Self, JwksError> {
        let timeout = Duration::from_millis(u64::from(jwt.jwks_check_timeout_ms));
        Self::new(url, ca_cert, server_name, timeout)
    }

    /// Dials through `dial` instead of TCP (tests drive a stalled or slow gateway on a paused
    /// clock over in-memory streams).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn with_dialer(mut self, dial: Arc<dyn Dial>) -> Self {
        self.dial = dial;
        self
    }

    /// The one overall timeout.
    #[cfg(test)]
    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }
}

/// The health signals of the check, which fortd renders (`fort_gate_jwks_mismatch_total`,
/// `fort_gate_jwks_check_failed_total`, `fort_degraded{reason="gate_jwks_mismatch"}`): none of
/// them is an input to a decision.
#[derive(Debug, Default)]
pub struct JwksSignals {
    mismatch: AtomicU64,
    failed: AtomicU64,
    degraded: AtomicBool,
    last_compared: AtomicI64,
}

impl JwksSignals {
    /// Checks that found a different key set.
    pub fn mismatch_total(&self) -> u64 {
        self.mismatch.load(Ordering::Relaxed)
    }

    /// Checks that could not run (connect, TLS, timeout, status, size or format).
    pub fn check_failed_total(&self) -> u64 {
        self.failed.load(Ordering::Relaxed)
    }

    /// Whether the last check that could compare found a mismatch.
    pub fn degraded(&self) -> bool {
        self.degraded.load(Ordering::Relaxed)
    }

    /// The Unix time, in seconds, of the last check that could compare the two key sets (a
    /// `Match` or a `Mismatch`), or 0 when none has: a `degraded` of 0 is "no mismatch seen", and
    /// says nothing about a gateway that was never reached.
    pub fn last_compared_secs(&self) -> i64 {
        self.last_compared.load(Ordering::Relaxed)
    }

    /// A mismatch sets `degraded` and counts; a match clears it; an unavailable check counts as
    /// failed and leaves `degraded` as it was.
    pub(crate) fn record(&self, outcome: JwksOutcome, now: TimestampMs) {
        let compared = || {
            self.last_compared
                .store(now.as_millis() / 1000, Ordering::Relaxed);
        };
        match outcome {
            JwksOutcome::Mismatch => {
                self.mismatch.fetch_add(1, Ordering::Relaxed);
                self.degraded.store(true, Ordering::Relaxed);
                compared();
            }
            JwksOutcome::Match => {
                self.degraded.store(false, Ordering::Relaxed);
                compared();
            }
            JwksOutcome::Unavailable => {
                self.failed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Runs the check against the shell's live key set.
pub struct JwksMonitor {
    pub(super) check: JwksCheck,
    pub(super) keys: Arc<Keys>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) interval: Duration,
    pub(super) signals: Arc<JwksSignals>,
}

impl JwksMonitor {
    /// The signals, for fortd's `/metrics`.
    pub fn signals(&self) -> Arc<JwksSignals> {
        Arc::clone(&self.signals)
    }

    /// One check: fetches the JWKS, compares it with the key files in force now (after any
    /// reload), records and returns the outcome.
    pub async fn check_once(&self) -> JwksOutcome {
        let outcome = match jwks_fetch::get_jwks(&self.check).await {
            Err(failure) => {
                tracing::warn!(
                    reason = failure.as_str(),
                    "gateway JWKS check could not run"
                );
                JwksOutcome::Unavailable
            }
            Ok(listed) => self.compare(&listed),
        };
        self.signals.record(outcome, self.clock.now());
        outcome
    }

    fn compare(&self, listed: &[Listed]) -> JwksOutcome {
        if self.keys.get().covers(listed, self.clock.now()) {
            return JwksOutcome::Match;
        }
        let kids: Vec<&str> = listed
            .iter()
            .map(|l| l.as_ref().map_or("(malformed)", |(kid, _)| kid.as_str()))
            .collect();
        tracing::error!(
            ?kids,
            "gateway JWKS differs from the extension-JWT key files"
        );
        JwksOutcome::Mismatch
    }

    /// Checks now, then every `gate.jwt.jwks_check_interval`, until `shutdown`. fortd starts it
    /// once `Runtime.info()` first succeeds.
    pub async fn run(self, shutdown: CancellationToken) {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                _ = self.check_once() => {}
            }
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(self.interval) => {}
            }
        }
    }
}

#[cfg(test)]
#[path = "jwks_tests.rs"]
mod tests;

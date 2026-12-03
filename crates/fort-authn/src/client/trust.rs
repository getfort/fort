//! [`TrustStore`]: CA pinning for the CLI's TLS client (AUTH-003, design/05 §2.3 step 1). The
//! fingerprint is the SHA-256 of the root certificate's DER, pinned per context in `config.toml`
//! on first use, and a changed CA is refused unless the person passes `--reset-trust`. Deciding
//! and saving are separate, so the caller pins only once the login has succeeded.

use std::fmt;

use sha2::{Digest, Sha256};

use super::{ClientError, CredentialStore};

/// SHA-256 of a CA certificate's DER.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// The fingerprint of a DER certificate.
    pub fn of_der(der: &[u8]) -> Self {
        Self(Sha256::digest(der).into())
    }

    /// 64 hex digits, any case, colons allowed (`--ca-fingerprint`, `config.toml`).
    pub fn parse(s: &str) -> Result<Self, ClientError> {
        let hex: Vec<u8> = s.bytes().filter(|&b| b != b':').collect();
        if hex.len() != 64 {
            return Err(ClientError::BadFingerprint);
        }
        let mut out = [0u8; 32];
        for (o, pair) in out.iter_mut().zip(hex.chunks_exact(2)) {
            let digit = |b: u8| (b as char).to_digit(16).ok_or(ClientError::BadFingerprint);
            let (hi, lo) = match pair {
                [h, l] => (digit(*h)?, digit(*l)?),
                _ => return Err(ClientError::BadFingerprint),
            };
            *o = u8::try_from(hi * 16 + lo).map_err(|_| ClientError::BadFingerprint)?;
        }
        Ok(Self(out))
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

/// What [`TrustStore::decide`] concluded about the server's CA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum TrustDecision {
    /// Matches the pin: nothing to save.
    Trusted,
    /// Nothing pinned yet: trust on first use, save this pin after login.
    Pin(Fingerprint),
    /// `--reset-trust` replaces a different pin.
    Replace {
        /// The pin being replaced.
        old: Fingerprint,
        /// The server's CA.
        new: Fingerprint,
    },
}

/// The per-context CA pins in `config.toml`.
#[derive(Clone, Debug)]
pub struct TrustStore {
    store: CredentialStore,
}

impl TrustStore {
    /// Pins under the store's CLI config directory.
    pub fn new(store: CredentialStore) -> Self {
        Self { store }
    }

    /// The pinned fingerprint of `context`, if any.
    pub fn pinned(&self, context: &str) -> Result<Option<Fingerprint>, ClientError> {
        let cfg = self.store.load_config()?;
        cfg.contexts
            .get(context)
            .and_then(|c| c.ca_fingerprint.as_deref())
            .map(Fingerprint::parse)
            .transpose()
    }

    /// `fort login`'s decision for the server's CA (`presented_der`): a given `expected`
    /// (`--ca-fingerprint`) must match it; then no pin ⇒ [`TrustDecision::Pin`], the same pin ⇒
    /// [`TrustDecision::Trusted`], a different pin ⇒ refused unless `reset_trust`.
    pub fn decide(
        &self,
        context: &str,
        presented_der: &[u8],
        expected: Option<&str>,
        reset_trust: bool,
    ) -> Result<TrustDecision, ClientError> {
        let presented = Fingerprint::of_der(presented_der);
        if let Some(e) = expected.map(Fingerprint::parse).transpose()?
            && e != presented
        {
            return Err(mismatch(e, presented));
        }
        Ok(match self.pinned(context)? {
            None => TrustDecision::Pin(presented),
            Some(p) if p == presented => TrustDecision::Trusted,
            Some(old) if reset_trust => TrustDecision::Replace {
                old,
                new: presented,
            },
            Some(p) => return Err(mismatch(p, presented)),
        })
    }

    /// For callers that never pin (the operator MCP server): the CA must match the pin.
    pub fn verify_only(&self, context: &str, presented_der: &[u8]) -> Result<(), ClientError> {
        let presented = Fingerprint::of_der(presented_der);
        match self.pinned(context)? {
            Some(p) if p == presented => Ok(()),
            Some(p) => Err(mismatch(p, presented)),
            None => Err(ClientError::NotPinned {
                context: context.to_owned(),
            }),
        }
    }

    /// Saves a [`TrustDecision::Pin`] or [`TrustDecision::Replace`] into `config.toml`. The
    /// decision is checked again against the pin as it is now, under the config lock: a pin
    /// another login saved in the meantime is never replaced without `--reset-trust`.
    pub fn commit(&self, context: &str, decision: TrustDecision) -> Result<(), ClientError> {
        let (expected_old, new) = match decision {
            TrustDecision::Trusted => return Ok(()),
            TrustDecision::Pin(new) => (None, new),
            TrustDecision::Replace { old, new } => (Some(old), new),
        };
        // Same rule as the credential file's name.
        self.store.cred_path(context)?;
        self.store.update_config(|cfg| {
            let ctx = cfg.contexts.entry(context.to_owned()).or_default();
            let now = ctx
                .ca_fingerprint
                .as_deref()
                .map(Fingerprint::parse)
                .transpose()?;
            if let Some(pinned) = now
                && pinned != new
                && now != expected_old
            {
                return Err(mismatch(pinned, new));
            }
            ctx.ca_fingerprint = Some(new.to_string());
            Ok(())
        })
    }
}

fn mismatch(pinned: Fingerprint, presented: Fingerprint) -> ClientError {
    ClientError::TrustMismatch {
        pinned: pinned.to_string(),
        presented: presented.to_string(),
    }
}

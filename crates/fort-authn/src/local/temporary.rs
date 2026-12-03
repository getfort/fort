//! The temporary password of a local account (M25d, design/18 §2): made on the server, hashed on
//! the shared worker pool with the local pepper, and handed to root once. It is never a client
//! input, never logged, and zeroised wherever Fort owns the buffer. The prost message that
//! carries it over the admin socket cannot be zeroised after encoding; that limit is documented
//! in the operator guide.

use std::fmt;
use std::sync::Arc;

use fort_store::types::PhcHash;
use zeroize::Zeroizing;

use super::service::LocalAuth;
use crate::tokens::{HashWorkers, Pepper, WorkerError, phc_hash, random32};

/// Crockford's base32 without `I`, `L`, `O` and `U`: no letter is mistaken for a digit.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 32 random bytes are 256 bits, which is 52 five-bit characters.
pub const TEMPORARY_PASSWORD_CHARS: usize = 52;

/// The alphabet's symbol for a 5-bit value.
fn symbol(v: u32) -> Result<char, ProvisionError> {
    usize::try_from(v)
        .ok()
        .and_then(|i| ALPHABET.get(i))
        .map(|b| char::from(*b))
        .ok_or(ProvisionError::Unavailable)
}

/// A temporary password. `Debug` never shows it.
pub struct TemporaryPassword(Zeroizing<String>);

impl TemporaryPassword {
    /// The text, for the one place that delivers it.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn generate() -> Result<Self, ProvisionError> {
        let bytes = random32().map_err(|_| ProvisionError::Unavailable)?;
        let mut out = Zeroizing::new(String::with_capacity(TEMPORARY_PASSWORD_CHARS));
        let (mut acc, mut bits) = (0u32, 0u32);
        for b in bytes.iter() {
            acc = (acc << 8) | u32::from(*b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(symbol((acc >> bits) & 31)?);
            }
            acc &= (1 << bits) - 1;
        }
        if bits > 0 {
            out.push(symbol((acc << (5 - bits)) & 31)?);
        }
        Ok(Self(out))
    }
}

impl fmt::Debug for TemporaryPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TemporaryPassword([redacted])")
    }
}

/// A new credential: the password to hand over once, and the verifier to store.
#[derive(Debug)]
pub struct StagedCredential {
    /// The password. Root receives it once.
    pub password: TemporaryPassword,
    /// Its Argon2id verifier under the local pepper.
    pub phc: PhcHash,
    /// The pepper's id, stored with the verifier.
    pub pepper_id: String,
}

/// Why no credential was made. Every case denies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProvisionError {
    /// No hashing slot in time, or the random source or the hash failed.
    #[error("credential provisioning unavailable")]
    Unavailable,
}

/// Makes temporary credentials on `LocalAuth`'s hash pool and pepper.
#[derive(Clone)]
pub struct LocalProvisioner {
    pepper: Arc<Pepper>,
    workers: HashWorkers,
}

impl fmt::Debug for LocalProvisioner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalProvisioner").finish_non_exhaustive()
    }
}

impl LocalProvisioner {
    /// Shares `auth`'s pepper and hash pool, so one budget bounds every Argon2 run.
    pub fn new(auth: &LocalAuth) -> Self {
        Self {
            pepper: Arc::clone(&auth.pepper),
            workers: auth.workers.clone(),
        }
    }

    /// A fresh password and its verifier. A busy pool, a failed hash or a failed random source is
    /// `Unavailable`: nothing is made, and the caller denies.
    pub async fn stage_credential(&self) -> Result<StagedCredential, ProvisionError> {
        let password = TemporaryPassword::generate()?;
        let pepper = Arc::clone(&self.pepper);
        let secret = Zeroizing::new(password.as_str().to_owned());
        let phc = self
            .workers
            .run(move || phc_hash(&pepper, &secret))
            .await
            .map_err(|e: WorkerError| match e {
                WorkerError::Busy | WorkerError::Unavailable => ProvisionError::Unavailable,
            })?
            .map_err(|_| ProvisionError::Unavailable)?;
        Ok(StagedCredential {
            password,
            phc,
            pepper_id: self.pepper.id().to_owned(),
        })
    }
}

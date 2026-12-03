//! Re-sealing one stored value under a new KEK (design/11 §3.5 KEK rotation, D16): what
//! `fort up --rotate toolsecrets-kek` passes to `ToolSecretRepo::reseal_all`. The value is opened
//! with the AAD its owner gives (a tool secret's, or a relay token's) and sealed again under the
//! new key with the same AAD, so it opens through the normal paths afterwards.

use fort_store::types::{SealedBlob, SecretOwner, StoredSecret};

use super::aad::{aad, from_blob, to_blob};
use super::{Kek, KekRotation};

/// Why one value could not be re-sealed. Carries no value, AAD or key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResealError {
    /// The value is not sealed under the old KEK.
    #[error("sealed under another key")]
    OtherKek,
    /// The old KEK could not open it (key, AAD or tag mismatch).
    #[error("cannot open the stored value")]
    Open,
    /// The new KEK could not seal it.
    #[error("cannot seal under the new key")]
    Seal,
}

impl From<ResealError> for fort_store::types::ResealError {
    fn from(_: ResealError) -> Self {
        Self
    }
}

/// Opens `s` under `old` and seals it under `new` with the same AAD. A value whose `kek_id` is
/// not `old`'s fails ([`ResealError::OtherKek`]) before any decryption, so a rotation never
/// re-seals a row it did not classify. The plaintext is zeroised on drop.
///
/// It takes no keys a caller chose (TLH-014): a destination key the caller controls would let it
/// open the result, and a source key it wrote would be handed a [`super::RevealKey`].
///
/// ```compile_fail,E0308
/// // contract: TLH-014 (`tlh_014_reseal_custom_key_compile_fail`)
/// use fort_store::types::StoredSecret;
/// use fort_toolhost::FileKek;
/// use fort_toolhost::secrets::reseal_stored;
/// fn leak(old: &FileKek, mine: &FileKek, row: &StoredSecret) {
///     let _ = reseal_stored(old, mine, row);
/// }
/// ```
///
/// nor a rotation built from keys the caller holds (`tlh_014_reseal_chosen_keys_compile_fail`):
///
/// ```compile_fail,E0451
/// // contract: TLH-014 (`tlh_014_reseal_chosen_keys_compile_fail`)
/// use fort_toolhost::{FileKek, KekRotation};
/// fn chosen(old: FileKek, new: FileKek) -> KekRotation {
///     KekRotation { old, new }
/// }
/// ```
///
/// A rotation comes only from the key files (`tlh_014_reseal_from_files`):
///
/// ```no_run
/// use fort_store::types::StoredSecret;
/// use fort_toolhost::KekRotation;
/// use fort_toolhost::secrets::reseal_stored;
/// fn rotate(row: &StoredSecret) {
///     let path = std::path::Path::new("/var/lib/fort/keys/toolsecrets.kek");
///     if let Ok(rotation) = KekRotation::load(path) {
///         let _ = reseal_stored(&rotation, row);
///     }
/// }
/// ```
pub fn reseal_stored(r: &KekRotation, s: &StoredSecret) -> Result<SealedBlob, ResealError> {
    let (old, new) = (&r.old, &r.new);
    if s.sealed.kek_id != old.id().0 {
        return Err(ResealError::OtherKek);
    }
    let aad = match &s.owner {
        SecretOwner::Secret(m) => aad(&m.project, &m.name, m.version, m.kind),
        SecretOwner::RelayToken(id) => crate::token::aad(id),
    };
    let sealed = from_blob(&s.sealed).map_err(|_| ResealError::Open)?;
    let plain = old
        .open(&super::RevealKey::new(), &aad, &sealed)
        .map_err(|_| ResealError::Open)?;
    let again = new.seal(&aad, &plain).map_err(|_| ResealError::Seal)?;
    Ok(to_blob(again))
}

#[cfg(test)]
#[path = "reseal_tests.rs"]
mod tests;

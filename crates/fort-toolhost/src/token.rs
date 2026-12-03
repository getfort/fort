//! The per-container relay token (design/10 §3.2, §6): 32 random bytes, base64url on the wire,
//! sealed under the KEK on the tool-server row. The AAD names the tool server only, so a KEK
//! rotation (`reseal_all` sees only the owner id) can rebuild it; the rev is in the plaintext, so
//! adoption opens it ([`RelayToken::open`]) and re-links only a container of that rev.

use aes_gcm::aead::Generate;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fort_core::toolhost::ToolServerId;
use fort_store::types::SealedBlob;
use zeroize::Zeroizing;

use crate::host::ToolHostError;
use crate::secrets::{Kek, KekId, Sealed};

const AAD_CONTEXT: &[u8] = b"fort/relaytoken/v1";
const LEN: usize = 32;

/// The relay token's AAD; `secrets::reseal_stored` re-seals under it too.
pub(crate) fn aad(id: &ToolServerId) -> Vec<u8> {
    [AAD_CONTEXT, b"\0", id.to_string().as_bytes()].concat()
}

/// One container's relay token and the revision it belongs to. No `Debug` of the bytes.
pub(crate) struct RelayToken {
    rev: u32,
    bytes: Zeroizing<[u8; LEN]>,
}

impl RelayToken {
    /// A fresh token for revision `rev`; an RNG failure is [`ToolHostError::SecretStore`].
    pub fn generate(rev: u32) -> Result<Self, ToolHostError> {
        let bytes = <[u8; LEN]>::try_generate().map_err(|_| ToolHostError::SecretStore)?;
        Ok(Self {
            rev,
            bytes: Zeroizing::new(bytes),
        })
    }

    pub fn encoded(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(self.bytes.as_slice()))
    }

    /// The revision this token belongs to.
    pub fn rev(&self) -> u32 {
        self.rev
    }

    /// Opens the row's sealed token of tool server `id`: AAD-bound to `id`, plaintext exactly
    /// `u32_be(rev) ‖ 32 bytes`. Any failure is [`ToolHostError::SecretStore`].
    pub fn open(
        kek: &dyn Kek,
        id: &ToolServerId,
        blob: &SealedBlob,
    ) -> Result<Self, ToolHostError> {
        let bad = |_| ToolHostError::SecretStore;
        let nonce: [u8; 12] = blob.nonce.as_slice().try_into().map_err(bad)?;
        let sealed = Sealed {
            nonce,
            ciphertext: blob.ciphertext.clone(),
            kek_id: KekId(blob.kek_id.clone()),
        };
        let plain = kek
            .open(&crate::secrets::RevealKey::new(), &aad(id), &sealed)
            .map_err(|_| ToolHostError::SecretStore)?;
        let (rev, token) = plain
            .split_first_chunk::<4>()
            .ok_or(ToolHostError::SecretStore)?;
        let bytes: [u8; LEN] = token.try_into().map_err(bad)?;
        Ok(Self {
            rev: u32::from_be_bytes(*rev),
            bytes: Zeroizing::new(bytes),
        })
    }

    /// Sealed for `ToolServerRepo::set_relay_token`; any KEK failure is `SecretStore`.
    pub fn seal(&self, kek: &dyn Kek, id: &ToolServerId) -> Result<SealedBlob, ToolHostError> {
        let mut plain = Zeroizing::new(Vec::with_capacity(4 + LEN));
        plain.extend_from_slice(&self.rev.to_be_bytes());
        plain.extend_from_slice(&*self.bytes);
        let s = kek
            .seal(&aad(id), &plain)
            .map_err(|_| ToolHostError::SecretStore)?;
        Ok(SealedBlob {
            nonce: s.nonce.to_vec(),
            ciphertext: s.ciphertext,
            kek_id: s.kek_id.0,
        })
    }
}

#[cfg(test)]
#[path = "token_tests.rs"]
mod tests;

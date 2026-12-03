//! The AAD a tool secret is sealed under (design/10 §2.3, design/15 §2.2 `tool_secrets`), and
//! the conversion between this crate's [`Sealed`] and the store's `SealedBlob`.

use fort_core::ProjectId;
use fort_core::toolhost::{SecretKind, SecretName};
use fort_store::types::SealedBlob;

use super::{KekId, Sealed, SecretError};

/// `tool_secrets.aad_context` of the rows this code writes (the column's default). v1 is the
/// only context and `aes-256-gcm` the only `alg`; a row with another would fail to open
/// (`Decrypt`), so a new one needs code that reads those columns.
const AAD_CONTEXT: &str = "fort/toolsecret/v1";

/// `aad_context ‖ 0x00 ‖ project_id ‖ 0x00 ‖ name ‖ 0x00 ‖ u32_be(version) ‖ 0x00 ‖ kind`: a
/// ciphertext moved to another project, name, version or kind fails to open (TLH-005).
pub(super) fn aad(
    project: &ProjectId,
    name: &SecretName,
    version: u32,
    kind: SecretKind,
) -> Vec<u8> {
    let project = project.to_string();
    let mut out = Vec::with_capacity(AAD_CONTEXT.len() + project.len() + name.as_str().len() + 16);
    for part in [
        AAD_CONTEXT.as_bytes(),
        project.as_bytes(),
        name.as_str().as_bytes(),
    ] {
        out.extend_from_slice(part);
        out.push(0);
    }
    out.extend_from_slice(&version.to_be_bytes());
    out.push(0);
    out.extend_from_slice(kind_text(kind).as_bytes());
    out
}

/// The `tool_secrets.kind` text.
const fn kind_text(kind: SecretKind) -> &'static str {
    match kind {
        SecretKind::Opaque => "opaque",
        SecretKind::Registry => "registry",
    }
}

/// What the store keeps of a sealed value.
pub(super) fn to_blob(sealed: Sealed) -> SealedBlob {
    SealedBlob {
        nonce: sealed.nonce.to_vec(),
        ciphertext: sealed.ciphertext,
        kek_id: sealed.kek_id.0,
    }
}

/// A stored value as [`Sealed`]; a nonce that is not 12 bytes cannot open (`Decrypt`).
pub(super) fn from_blob(blob: &SealedBlob) -> Result<Sealed, SecretError> {
    Ok(Sealed {
        nonce: blob
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| SecretError::Decrypt)?,
        ciphertext: blob.ciphertext.clone(),
        kek_id: KekId(blob.kek_id.clone()),
    })
}

#[cfg(test)]
#[path = "aad_tests.rs"]
mod tests;

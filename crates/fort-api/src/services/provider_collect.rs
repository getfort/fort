//! Reading `RegisterProvider`'s and `RotateProvider`'s client streams (design/08 §2.3, PRV-004): the header first and
//! once, then secret parts, at most 64 messages; `API_KEY` ≤ 4 KiB, each AWS field ≤ 2 KiB,
//! `GCP_PRIVATE_KEY` ≤ 8 KiB, all of them ≤ `providers.max_secret_bytes`. Every buffer is a
//! `Zeroizing<Vec<u8>>` sized to its field's limit up front, so it never reallocates and leaves
//! no copy behind. Secrets are never logged, echoed or hashed.

use std::collections::{BTreeMap, BTreeSet};

use fort_core::provider::SecretString;
use fort_proto::v1::{
    RegisterHeader, RegisterProviderRequest, RotateHeader, RotateProviderRequest, SecretField,
    SecretPart, register_provider_request, rotate_provider_request,
};
use tonic::Streaming;
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::ApiError;

/// The most messages one stream may carry, the header included.
const MAX_MESSAGES: usize = 64;

/// A secret part's field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Field {
    ApiKey,
    AwsAccessKeyId,
    AwsSecretAccessKey,
    AwsSessionToken,
    GcpPrivateKey,
}

impl Field {
    fn from_pb(f: i32) -> Option<Self> {
        Some(match SecretField::try_from(f).ok()? {
            SecretField::ApiKey => Self::ApiKey,
            SecretField::AwsAccessKeyId => Self::AwsAccessKeyId,
            SecretField::AwsSecretAccessKey => Self::AwsSecretAccessKey,
            SecretField::AwsSessionToken => Self::AwsSessionToken,
            SecretField::GcpPrivateKey => Self::GcpPrivateKey,
            SecretField::Unspecified => return None,
        })
    }

    /// The field's limit in bytes (§2.3).
    const fn limit(self) -> usize {
        match self {
            Self::ApiKey => 4 * 1024,
            Self::AwsAccessKeyId | Self::AwsSecretAccessKey | Self::AwsSessionToken => 2 * 1024,
            Self::GcpPrivateKey => 8 * 1024,
        }
    }
}

/// The secret parts of one stream, by field. `Debug` shows only the field names.
#[derive(Default)]
pub(crate) struct Secrets(BTreeMap<Field, Zeroizing<Vec<u8>>>);

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

impl Secrets {
    /// The fields sent.
    pub(crate) fn fields(&self) -> BTreeSet<Field> {
        self.0.keys().copied().collect()
    }

    /// Moves `f`'s value out (it was checked to be UTF-8 when read); the buffer is not copied.
    pub(crate) fn take(&mut self, f: Field) -> Option<SecretString> {
        let mut buf = self.0.remove(&f)?;
        match String::from_utf8(std::mem::take(&mut *buf)) {
            Ok(s) => Some(SecretString::new(s)),
            Err(e) => {
                e.into_bytes().zeroize();
                None
            }
        }
    }
}

fn bad(field: &str, description: &str) -> ApiError {
    ApiError::invalid(field, description)
}

/// One message of a register or rotate stream.
pub(crate) enum Part<H> {
    /// The header.
    Header(H),
    /// A secret part.
    Secret(SecretPart),
}

/// A stream message that is a header or a secret part.
pub(crate) trait StreamMsg: prost::Message + Default + Send + 'static {
    /// Its header type.
    type Header;
    /// Its part; `None` for a message with none.
    fn part(self) -> Option<Part<Self::Header>>;
}

impl StreamMsg for RegisterProviderRequest {
    type Header = RegisterHeader;
    fn part(self) -> Option<Part<RegisterHeader>> {
        Some(match self.msg? {
            register_provider_request::Msg::Header(h) => Part::Header(h),
            register_provider_request::Msg::Secret(p) => Part::Secret(p),
        })
    }
}

impl StreamMsg for RotateProviderRequest {
    type Header = RotateHeader;
    fn part(self) -> Option<Part<RotateHeader>> {
        Some(match self.msg? {
            rotate_provider_request::Msg::Header(h) => Part::Header(h),
            rotate_provider_request::Msg::Secret(p) => Part::Secret(p),
        })
    }
}

/// The next message's part; `None` only at the end of the stream. A message with no part is
/// refused, never taken for the end.
async fn next<M: StreamMsg>(s: &mut Streaming<M>) -> Result<Option<Part<M::Header>>, ApiError> {
    let msg = s.message().await.map_err(|st| match st.code() {
        // A frame above the size limit (`authz::body`, API-009) stays a size error.
        tonic::Code::ResourceExhausted | tonic::Code::OutOfRange => ApiError::TooLarge,
        _ => bad("secret", "the stream ended with an error"),
    })?;
    match msg {
        None => Ok(None),
        Some(m) => m
            .part()
            .map(Some)
            .ok_or_else(|| bad("msg", "every message must be a header or a secret part")),
    }
}

/// The header, then every secret part, within the limits; `max_total` is
/// `providers.max_secret_bytes`. Any refusal wipes what was read.
pub(crate) async fn collect<M: StreamMsg>(
    mut s: Streaming<M>,
    max_total: usize,
) -> Result<(M::Header, Secrets), ApiError> {
    let Some(Part::Header(header)) = next(&mut s).await? else {
        return Err(bad("header", "must be the first message"));
    };
    let mut secrets = Secrets::default();
    let (mut messages, mut total) = (1usize, 0usize);
    while let Some(m) = next(&mut s).await? {
        messages += 1;
        let part = match m {
            Part::Header(_) => return Err(bad("header", "must be sent once")),
            Part::Secret(p) => p,
        };
        let refused = if messages > MAX_MESSAGES {
            Some(bad("secret", "a stream carries at most 64 messages"))
        } else {
            add(&mut secrets, part.field, &part.chunk, &mut total, max_total).err()
        };
        // `part.chunk` is a view of tonic's receive buffer, not a copy: that buffer is the
        // transport's, which Fort cannot wipe (design/08, PRV-004).
        drop(part);
        if let Some(e) = refused {
            return Err(e);
        }
    }
    for buf in secrets.0.values() {
        if buf.is_empty() {
            return Err(bad("secret.chunk", "a secret field must not be empty"));
        }
        if std::str::from_utf8(buf).is_err() {
            return Err(bad("secret.chunk", "a secret must be UTF-8 text"));
        }
    }
    Ok((header, secrets))
}

/// Appends `chunk` to its field within the field's and the stream's limits.
fn add(
    secrets: &mut Secrets,
    field: i32,
    chunk: &[u8],
    total: &mut usize,
    max_total: usize,
) -> Result<(), ApiError> {
    let f = Field::from_pb(field).ok_or_else(|| bad("secret.field", "unknown secret field"))?;
    let buf = secrets
        .0
        .entry(f)
        .or_insert_with(|| Zeroizing::new(Vec::with_capacity(f.limit())));
    if buf.len().saturating_add(chunk.len()) > f.limit() {
        return Err(bad(
            "secret.chunk",
            "the secret field is above its size limit",
        ));
    }
    *total = total.saturating_add(chunk.len());
    if *total > max_total {
        return Err(bad(
            "secret",
            "the secrets are above providers.max_secret_bytes",
        ));
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

//! What `GetToolLogs` redacts (API-002, owner decision on #137): a container's own relay token
//! and the credentials its builder injected. Only the builder may reveal a tool secret
//! (TLH-014), so they are read here. Each credential's fingerprint, an HMAC-SHA256 under a key
//! that exists only in this process, is recorded when the container is built, and checked when
//! its logs are read: equal fingerprints prove the values revealed now are the ones it was
//! given, which a version cannot (a deleted and recreated secret starts again at version 1).

use std::fmt;
use std::sync::OnceLock;

use aes_gcm::aead::Generate;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::credential_text;
use crate::host::ToolHostError;
use crate::secrets::{RevealKey, ToolSecrets};
use crate::spec::ToolServerSpec;

/// One credential's fingerprint.
pub(crate) type Print = [u8; 32];

/// What every redaction leaves in a line.
const REDACTED: &str = "[redacted]";

/// The fingerprint key: drawn once from the OS RNG, never stored or sent anywhere.
static KEY: OnceLock<Option<Zeroizing<[u8; 32]>>> = OnceLock::new();

fn key() -> Result<&'static [u8; 32], ToolHostError> {
    let key = KEY.get_or_init(|| <[u8; 32]>::try_generate().ok().map(Zeroizing::new));
    key.as_deref().ok_or(ToolHostError::SecretStore)
}

/// `HMAC-SHA256(key, value)`; an RNG failure is `SecretStore`.
pub(crate) fn fingerprint(value: &[u8]) -> Result<Print, ToolHostError> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key()?)
        .map_err(|_| ToolHostError::SecretStore)?;
    mac.update(value);
    Ok(mac.finalize().into_bytes().into())
}

/// The values to cut out of a log line, longest first so no shorter one splits a longer one.
pub struct Redactor {
    values: Vec<Zeroizing<String>>,
}

impl Redactor {
    fn new(mut values: Vec<Zeroizing<String>>) -> Self {
        values.retain(|v| !v.is_empty());
        values.sort_by_key(|v| std::cmp::Reverse(v.len()));
        Self { values }
    }

    /// Replaces every exact occurrence of each value with `[redacted]`.
    pub fn apply(&self, line: &mut String) {
        for v in &self.values {
            if line.contains(v.as_str()) {
                *line = line.replace(v.as_str(), REDACTED);
            }
        }
    }
}

impl fmt::Debug for Redactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Redactor({} values)", self.values.len())
    }
}

/// Reveals each of `spec`'s credentials once and returns the redactor (with `token`, the
/// container's `FORT_RELAY_TOKEN`) and each value's fingerprint, in the spec's order. Any
/// failure is `SecretStore`: the caller then reads no line.
pub(crate) async fn redactions(
    secrets: &dyn ToolSecrets,
    spec: &ToolServerSpec,
    token: &str,
) -> Result<(Redactor, Vec<Print>), ToolHostError> {
    let mut values = vec![Zeroizing::new(token.to_owned())];
    let mut prints = Vec::with_capacity(spec.credentials.len());
    for c in &spec.credentials {
        let (value, _version) = secrets
            .reveal(&spec.project, &c.secret, &RevealKey::new())
            .await
            .map_err(|_| ToolHostError::SecretStore)?;
        prints.push(fingerprint(value.expose())?);
        values.push(Zeroizing::new(credential_text(&value)?.to_owned()));
    }
    Ok((Redactor::new(values), prints))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redactor_cuts_every_copy_longest_first() {
        let values = ["abc", "abcdef", ""].map(|v| Zeroizing::new(v.to_owned()));
        let r = Redactor::new(values.to_vec());
        let mut line = "x abcdef y abc z abcdef".to_owned();
        r.apply(&mut line);
        assert_eq!(line, "x [redacted] y [redacted] z [redacted]");
        assert_eq!(format!("{r:?}"), "Redactor(2 values)");
    }

    #[test]
    fn fingerprints_bind_the_value() {
        let (a, b) = (fingerprint(b"one").unwrap(), fingerprint(b"two").unwrap());
        assert_eq!(a, fingerprint(b"one").unwrap());
        assert_ne!(a, b);
    }
}

/// Capture credentials only through the existing builder reveal boundary.
pub(crate) async fn startup_redactions(
    secrets: &dyn ToolSecrets,
    project: fort_core::ProjectId,
    credentials: &[fort_core::policy_ir::CredentialRef],
    token: &str,
) -> Result<(Redactor, Vec<Print>), ToolHostError> {
    if credentials.len() > 16 {
        return Err(ToolHostError::SecretStore);
    }
    let mut values = vec![Zeroizing::new(token.to_owned())];
    let mut prints = Vec::with_capacity(credentials.len());
    for c in credentials {
        let (value, _) = secrets
            .reveal(&project, &c.secret, &RevealKey::new())
            .await
            .map_err(|_| ToolHostError::SecretStore)?;
        if value.expose().len() > 65536 {
            return Err(ToolHostError::SecretStore);
        }
        prints.push(fingerprint(value.expose())?);
        values.push(Zeroizing::new(credential_text(&value)?.to_owned()));
    }
    Ok((Redactor::new(values), prints))
}
pub(crate) async fn verify_startup_prints(
    secrets: &dyn ToolSecrets,
    project: fort_core::ProjectId,
    credentials: &[fort_core::policy_ir::CredentialRef],
    given: &[Print],
) -> Result<bool, ToolHostError> {
    let (_, now) = startup_redactions(secrets, project, credentials, "").await?;
    Ok(now == given)
}
impl Redactor {
    pub(crate) fn startup_lines(
        &self,
        raw: &crate::container::StartupOutput,
        deadline: tokio::time::Instant,
        stop: &tokio::sync::watch::Receiver<()>,
    ) -> Result<crate::startup::render::Rendered, crate::container::DockerError> {
        let mut sink = crate::startup::render::Sink::new();
        let (stdout, stderr) = raw.parts();
        for (err, bytes) in [(false, stdout), (true, stderr)] {
            sink.stream(err);
            let mut rest =
                std::str::from_utf8(bytes).map_err(|_| crate::container::DockerError::Failed)?;
            while !rest.is_empty() {
                if tokio::time::Instant::now() >= deadline
                    || !matches!(stop.has_changed(), Ok(false))
                {
                    return Err(crate::container::DockerError::Timeout);
                }
                let mut matched = None;
                for value in &self.values {
                    if tokio::time::Instant::now() >= deadline
                        || !matches!(stop.has_changed(), Ok(false))
                    {
                        return Err(crate::container::DockerError::Timeout);
                    }
                    if rest.starts_with(value.as_str()) {
                        matched = Some(value.len());
                        break;
                    }
                }
                let n = if let Some(n) = matched {
                    sink.push(REDACTED);
                    n
                } else {
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or(crate::container::DockerError::Failed)?;
                    let n = ch.len_utf8();
                    sink.push(rest.get(..n).ok_or(crate::container::DockerError::Failed)?);
                    n
                };
                rest = rest.get(n..).ok_or(crate::container::DockerError::Failed)?;
            }
        }
        Ok(sink.finish())
    }
}
#[cfg(test)]
#[path = "redact/startup_tests.rs"]
mod startup_tests;

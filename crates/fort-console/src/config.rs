//! Start-up checks of `[console]` against `[auth]` (design/17 §3.1, §3.9, CON-006), the client
//! secret, and the console client as an accepted audience (§3.1).

use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use fort_authn::{IssuerSettings, OidcSettings};
use fort_config::auth::{AuthConfig, Bearer, OidcIssuer};
use fort_config::console::ConsoleConfig;
use zeroize::Zeroizing;

use crate::{ConsoleDeps, ConsoleError};

/// Largest client-secret file accepted.
const MAX_SECRET: u64 = 4096;

/// `[console]` resolved against `[auth]` and the authenticator's settings.
pub(crate) struct Resolved {
    /// `console.public_origin`.
    pub(crate) origin: String,
    /// The public URL is plain `http` (loopback mode).
    pub(crate) plain_http: bool,
    /// The name shown in the console's header.
    pub(crate) environment_name: String,
    /// The OIDC sign-in, absent on a local-only console (design/18 §1).
    pub(crate) oidc: Option<OidcResolved>,
}

/// The selected issuer and the console's IdP client.
pub(crate) struct OidcResolved {
    /// The selected issuer's `[auth]` entry (bearer, scopes).
    pub(crate) issuer: OidcIssuer,
    /// The same issuer's resolved settings.
    pub(crate) settings: IssuerSettings,
    /// The console's IdP client.
    pub(crate) client_id: String,
    /// Its secret, sent only to the token endpoint.
    pub(crate) client_secret: Option<Zeroizing<String>>,
    /// `<public_url>/auth/callback`.
    pub(crate) redirect_uri: String,
}

impl OidcResolved {
    /// Which token is the session's bearer.
    pub(crate) fn bearer(&self) -> Bearer {
        self.issuer.bearer
    }
}

/// Checks and resolves `deps`; every error refuses to start the console.
pub(crate) fn resolve(deps: &ConsoleDeps) -> Result<Resolved, ConsoleError> {
    let c = &deps.config;
    // CON-006 again, after fort-config: never plain HTTP on a non-loopback address.
    if !c.listen.ip().to_canonical().is_loopback() && !c.tls() {
        return Err(ConsoleError::PlainNotLoopback(c.listen));
    }
    let origin = c
        .public_origin()
        .ok_or(ConsoleError::PublicUrl("not scheme://host[:port]"))?;
    if c.plain_http() {
        let host = origin.trim_start_matches("http://");
        let host = host.rsplit_once(':').map_or(host, |(h, _)| h);
        let loopback_host = matches!(host, "localhost" | "127.0.0.1");
        if c.tls() || !c.listen.ip().to_canonical().is_loopback() || !loopback_host {
            return Err(ConsoleError::PublicUrl(
                "http only for localhost or 127.0.0.1 on a loopback listener without TLS",
            ));
        }
    }
    // A local-only console signs in through `[auth.local]` alone; with neither, nobody can.
    let oidc = if deps.auth.oidc.issuers.is_empty() && c.oidc.issuer.is_none() {
        if deps.local.is_none() {
            return Err(ConsoleError::NoIssuer);
        }
        None
    } else {
        Some(resolve_oidc(deps, &origin)?)
    };
    Ok(Resolved {
        origin,
        plain_http: c.plain_http(),
        environment_name: c.environment_name.clone().unwrap_or_else(host_name),
        oidc,
    })
}

/// The OIDC half of [`resolve`].
fn resolve_oidc(deps: &ConsoleDeps, origin: &str) -> Result<OidcResolved, ConsoleError> {
    let c = &deps.config;
    let issuer = c
        .selected_issuer(&deps.auth)
        .ok_or(ConsoleError::NoIssuer)?
        .clone();
    let settings = deps
        .oidc
        .issuers
        .iter()
        .find(|s| s.name.as_str() == issuer.name)
        .ok_or(ConsoleError::ConfigInvalid(
            "issuer missing from the OIDC settings",
        ))?
        .clone();
    let client_id = c
        .client_id(&deps.auth)
        .filter(|id| !id.is_empty())
        .ok_or(ConsoleError::ConfigInvalid("no console client id"))?;
    let client_secret = c
        .oidc
        .client_secret_file
        .as_deref()
        .map(read_secret)
        .transpose()?;
    Ok(OidcResolved {
        issuer,
        settings,
        client_id,
        client_secret,
        redirect_uri: format!("{origin}/auth/callback"),
    })
}

/// The host name, for `console.environment_name`'s default.
fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.len() <= 64 && !s.chars().any(char::is_control))
        .unwrap_or_else(|| "fort".to_owned())
}

/// The process's effective uid, without `unsafe`: the owner of `/proc/self` on Linux, else
/// the owner of a file this process creates (and removes) in the temporary directory, which is
/// the effective uid on every Unix (macOS development hosts included).
fn own_uid() -> Option<u32> {
    if let Ok(m) = std::fs::metadata("/proc/self") {
        return Some(m.uid());
    }
    let name = format!(".fort-console-uid-{}", crate::rand::token32()?.as_str());
    let path = std::env::temp_dir().join(name);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .ok()?;
    let uid = file.metadata().ok().map(|m| m.uid());
    drop(file);
    let _ = std::fs::remove_file(&path);
    uid
}

/// The client secret in `path`: a regular file of one non-empty line, at most 4 KiB, no group
/// or other permission bits, owned by root or by fortd's own user. Errors name the reason,
/// never the contents.
pub(crate) fn read_secret(path: &Path) -> Result<Zeroizing<String>, ConsoleError> {
    let bad = |why: &str| ConsoleError::ClientSecret(format!("{}: {why}", path.display()));
    let mut file = std::fs::File::open(path).map_err(|e| bad(&e.kind().to_string()))?;
    let meta = file.metadata().map_err(|e| bad(&e.kind().to_string()))?;
    if !meta.is_file() {
        return Err(bad("not a regular file"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(bad("readable by group or others; run `chmod 600` on it"));
    }
    if meta.uid() != 0 && Some(meta.uid()) != own_uid() {
        return Err(bad("must be owned by root or by fortd's user"));
    }
    if meta.len() > MAX_SECRET {
        return Err(bad("larger than 4 KiB"));
    }
    let mut text = Zeroizing::new(String::new());
    (&mut file)
        .take(MAX_SECRET)
        .read_to_string(&mut text)
        .map_err(|_| bad("not UTF-8 text"))?;
    let secret = text.trim_end_matches(['\n', '\r']);
    if secret.is_empty() || secret.chars().any(char::is_control) {
        return Err(bad("must be one non-empty line"));
    }
    Ok(Zeroizing::new(secret.to_owned()))
}

/// Makes the selected issuer accept the console's separate client as an audience (design/17
/// §3.1): sets its `console_client_id` only when the console is enabled and its client differs
/// from the issuer's. fortd calls this before building the `OidcAuthenticator`.
pub fn console_audience(console: &ConsoleConfig, auth: &AuthConfig, settings: &mut OidcSettings) {
    if !console.enabled {
        return;
    }
    let (Some(issuer), Some(client)) = (console.selected_issuer(auth), console.client_id(auth))
    else {
        return;
    };
    if client == issuer.client_id {
        return;
    }
    if let Some(s) = settings
        .issuers
        .iter_mut()
        .find(|s| s.name.as_str() == issuer.name)
    {
        s.console_client_id = Some(client);
    }
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;

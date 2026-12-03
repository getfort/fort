//! Which step-up client secret an issuer sends (SPA-456). It follows the issuer's step-up
//! client: the issuer's own `step_up_client_secret_path`, else the global
//! `step_up.oidc.client_secret_path` when the issuer's step-up client **is** the global one,
//! else none. A secret that cannot be loaded is an error, never "send none".

use std::path::{Path, PathBuf};

use fort_config::auth::OidcIssuer;
use zeroize::Zeroizing;

use crate::config::OidcConfigError;

/// Where an issuer's secret comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SecretSource {
    /// The issuer's own `step_up_client_secret_path`.
    Own(PathBuf),
    /// The global `step_up.oidc.client_secret_path`.
    Global(PathBuf),
    /// None.
    None,
}

/// Whether `i` uses the global step-up client: the default issuer with no `step_up_client_id` of
/// its own (`step_up.oidc.client_id`, or its own `client_id` when that is unset: the global
/// secret has always gone with the default issuer's client in a one-issuer install).
pub(crate) fn uses_global_client(i: &OidcIssuer) -> bool {
    i.default && i.step_up_client_id.is_none()
}

/// The source of `i`'s secret, given the global key's path.
pub(crate) fn source_of(i: &OidcIssuer, global: Option<&Path>) -> SecretSource {
    match (&i.step_up_client_secret_path, global) {
        (Some(own), _) => SecretSource::Own(own.clone()),
        (None, Some(g)) if uses_global_client(i) => SecretSource::Global(g.to_path_buf()),
        (None, _) => SecretSource::None,
    }
}

/// The secret `source` names, read from its file (`secret::read`'s rules: a private regular
/// file, one line); errors name the file and the reason, never its contents.
pub(crate) fn load(source: &SecretSource) -> Result<Option<Zeroizing<String>>, OidcConfigError> {
    match source {
        SecretSource::Own(p) | SecretSource::Global(p) => super::secret::read(p).map(Some),
        SecretSource::None => Ok(None),
    }
}

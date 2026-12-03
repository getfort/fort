//! The connection to fortd (design/06 §2.11): TLS trusting only the pinned CA (`trust`), or
//! the admin socket for `--socket` (no TLS, no bearer); the bearer from the credential cache
//! (`FORT_TOKEN` first), refreshed before a call and once more on `TOKEN_EXPIRED`; server
//! errors mapped to [`CliError::Rpc`] from their `ErrorDetail`, never from raw status text.

use std::future::Future;
use std::time::Duration;

use fort_authn::client::{Credential, CredentialStore, Fingerprint, Refresher, TrustDecision};
use fort_proto::v1::{ErrorCode, ErrorDetail};
use prost::Message as _;
use tonic::metadata::MetadataValue;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint};
use tonic::{Code, Request, Status};

use crate::trust::{self, Mode};
use crate::{CliError, Ctx, Settings};

/// The `type_url` of a packed `fort.v1.ErrorDetail` (fort-api's error model, design/06 §2.5).
const ERROR_DETAIL_TYPE_URL: &str = "type.googleapis.com/fort.v1.ErrorDetail";

/// The CLI's credential store for `ctx` (`FORT_TOKEN` takes precedence, never written).
pub(crate) fn store(ctx: &Ctx) -> Result<CredentialStore, CliError> {
    Ok(CredentialStore::with_env_token(
        ctx.dir()?,
        ctx.fort_token.clone(),
    ))
}

/// Where the bearer comes from.
enum Bearer {
    /// None: an anonymous call, or the admin socket.
    None,
    /// A credential not saved yet (`fort login` before `WhoAmI`).
    Fixed(Credential),
    /// The context's cached credential, refreshed as needed.
    Cached {
        refresher: Refresher,
        store: CredentialStore,
        context: String,
        current: Credential,
        /// The credential is `FORT_TOKEN`'s.
        env: bool,
    },
}

/// One connection to fortd.
pub(crate) struct Conn {
    channel: Channel,
    bearer: Bearer,
    timeout: Duration,
    /// The CA this connection trusts (TLS only).
    ca: Option<Fingerprint>,
}

impl Conn {
    /// Connects as `settings` say. The returned decision is what `fort login` commits after a
    /// successful `WhoAmI` ([`TrustDecision::Trusted`] for the socket and for `Mode::Verify`).
    pub(crate) async fn open(
        ctx: &Ctx,
        settings: &Settings,
        mode: &Mode,
    ) -> Result<(Self, TrustDecision), CliError> {
        let (endpoint, decision, ca_fp) = if settings.socket {
            let uri = format!("unix:{}", ctx.admin_socket.display());
            (endpoint(&uri)?, TrustDecision::Trusted, None)
        } else {
            trust::install_provider();
            let store = store(ctx)?;
            let (ca, decision) = trust::pinned_ca(
                &store,
                &settings.context,
                &settings.server,
                settings.timeout,
                mode,
            )
            .await?;
            let tls = ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(trust::pem(&ca)))
                .domain_name(trust::host_of(&settings.server))
                .timeout(settings.timeout);
            let e = endpoint(&format!("https://{}", settings.server))?
                .tls_config(tls)
                .map_err(|_| CliError::Internal("TLS configuration"))?;
            (e, decision, Some(Fingerprint::of_der(&ca)))
        };
        // The whole connect (TCP and TLS) is bounded by `--timeout`; so is every call (`unary`).
        let unreachable =
            || CliError::Connect(format!("cannot reach the Fort API at {}", settings.server));
        let channel = tokio::time::timeout(
            settings.timeout,
            endpoint.connect_timeout(settings.timeout).connect(),
        )
        .await
        .map_err(|_| unreachable())?
        .map_err(|_| unreachable())?;
        Ok((
            Self {
                channel,
                bearer: Bearer::None,
                timeout: settings.timeout,
                ca: ca_fp,
            },
            decision,
        ))
    }

    /// Uses the context's cached credential; the admin socket takes none.
    pub(crate) async fn with_cached(
        mut self,
        ctx: &Ctx,
        settings: &Settings,
    ) -> Result<Self, CliError> {
        if settings.socket {
            return Ok(self);
        }
        let store = store(ctx)?;
        let refresher = Refresher::new(store.clone(), ctx.clock.clone());
        let loaded = refresher.ensure_fresh(&settings.context).await?;
        let env = ctx.fort_token.is_some();
        let current = bound_here(&store, &settings.context, &loaded, self.ca, env)?;
        self.bearer = Bearer::Cached {
            refresher,
            store,
            context: settings.context.clone(),
            current,
            env,
        };
        Ok(self)
    }

    /// Uses `cred` as it is (not saved yet).
    pub(crate) fn with_credential(mut self, cred: Credential) -> Self {
        self.bearer = Bearer::Fixed(cred);
        self
    }

    /// A connection that trusted `ca`, without dialling anyone (tests of what is sent where).
    #[cfg(test)]
    pub(crate) fn trusting(ca: Fingerprint) -> Self {
        Self {
            channel: Endpoint::from_static("http://127.0.0.1:9").connect_lazy(),
            bearer: Bearer::None,
            timeout: Duration::from_secs(1),
            ca: Some(ca),
        }
    }

    /// Uses `t` as the per-call deadline from now on (`fort apply`, whose server side may wait
    /// for the apply lock first).
    pub(crate) fn set_timeout(&mut self, t: Duration) {
        self.timeout = t;
    }

    /// The fingerprint of the CA this connection trusts (`None` on the admin socket).
    pub(crate) fn ca(&self) -> Option<Fingerprint> {
        self.ca
    }

    /// The credential in use now (after any refresh).
    pub(crate) fn credential(&self) -> Option<&Credential> {
        match &self.bearer {
            Bearer::None => None,
            Bearer::Fixed(c) | Bearer::Cached { current: c, .. } => Some(c),
        }
    }

    fn header(&self) -> Result<Option<MetadataValue<tonic::metadata::Ascii>>, CliError> {
        let Some(cred) = self.credential() else {
            return Ok(None);
        };
        let token = cred
            .bearer_token()
            .ok_or(CliError::Internal("the credential has no bearer token"))?;
        MetadataValue::try_from(format!("Bearer {token}"))
            .map(Some)
            .map_err(|_| CliError::Internal("the bearer token is not a valid header"))
    }

    /// One unary call: `call(channel, request)` with the bearer attached. On `UNAUTHENTICATED`
    /// with `ErrorDetail.code = TOKEN_EXPIRED` the cached credential is refreshed once and the
    /// call retried once.
    pub(crate) async fn unary<Q, A, F, Fut>(&mut self, msg: Q, call: F) -> Result<A, CliError>
    where
        Q: Clone,
        F: Fn(Channel, Request<Q>) -> Fut,
        Fut: Future<Output = Result<tonic::Response<A>, Status>>,
    {
        self.unary_status(msg, call)
            .await?
            .map_err(|s| status_error(&s))
    }

    /// [`Self::unary`], but the server's refusal comes back as its `Status`, so the caller can
    /// read the `ErrorDetail` (its code and sub-reason) and act on it; a failure to make the call
    /// at all (a timeout, an unusable credential) is the outer error.
    pub(crate) async fn unary_status<Q, A, F, Fut>(
        &mut self,
        msg: Q,
        call: F,
    ) -> Result<Result<A, Status>, CliError>
    where
        Q: Clone,
        F: Fn(Channel, Request<Q>) -> Fut,
        Fut: Future<Output = Result<tonic::Response<A>, Status>>,
    {
        for attempt in 0..2 {
            let mut req = Request::new(msg.clone());
            if let Some(h) = self.header()? {
                req.metadata_mut().insert("authorization", h);
            }
            // A local deadline, so an expired `--timeout` is exit 7, never tonic's CANCELLED.
            let answer = tokio::time::timeout(self.timeout, call(self.channel.clone(), req))
                .await
                .map_err(|_| timed_out(self.timeout))?;
            match answer {
                Ok(resp) => return Ok(Ok(resp.into_inner())),
                Err(s) if attempt == 0 && token_expired(&s) && self.refresh().await? => {}
                Err(s) => return Ok(Err(s)),
            }
        }
        Err(CliError::Internal("retry loop ended"))
    }

    /// Refreshes a cached credential after `TOKEN_EXPIRED`; `false` when there is none.
    async fn refresh(&mut self) -> Result<bool, CliError> {
        let Bearer::Cached {
            refresher,
            store,
            context,
            current,
            env,
        } = &mut self.bearer
        else {
            return Ok(false);
        };
        let fresh = refresher.force_refresh(context, current).await?;
        // `force_refresh` returns the file's credential when another process replaced it. That
        // may be a new login to another server: it is sent over this connection only if it is
        // the same sign-in and the context still pins the CA this connection trusts.
        if !same_login(current, &fresh) {
            return Err(context_changed());
        }
        *current = bound_here(store, context, &fresh, self.ca, *env)?;
        Ok(true)
    }
}

/// The credential to send over a connection that trusted `ca`, given `got` from the store.
///
/// `fort login` saves each credential bound to the CA of its server, in the same file
/// (`save_bound`), so one read gives a consistent pair with no lock. The credential is used
/// only if that CA is this connection's and the file still holds the same sign-in as `got`.
/// The file's copy is returned, so a refresh by another process is picked up. A credential
/// saved without a binding (`FORT_TOKEN`, an older file) falls back to the context's pin.
fn bound_here(
    store: &CredentialStore,
    context: &str,
    got: &Credential,
    ca: Option<Fingerprint>,
    env: bool,
) -> Result<Credential, CliError> {
    let Some(ca) = ca else {
        return Ok(got.clone());
    };
    match store.load_bound(context)? {
        (file, Some(bound)) if bound == ca && same_login(got, &file) => Ok(file),
        (_, Some(_)) => Err(context_changed()),
        // `FORT_TOKEN` is given for this run and never saved: the context's pin applies.
        (_, None) if env => {
            pin_holds(store, context, ca)?;
            Ok(got.clone())
        }
        // A saved credential that names no server could be another server's: never sent.
        (_, None) => Err(CliError::Client {
            message: format!(
                "the saved credential for context `{context}` names no server; run `fort login`"
            ),
            exit: crate::exit::UNAUTHENTICATED,
        }),
    }
}

/// The context still pins `ca` (for credentials saved without a binding).
fn pin_holds(store: &CredentialStore, context: &str, ca: Fingerprint) -> Result<(), CliError> {
    let cfg = store.load_config()?;
    let pinned = cfg
        .contexts
        .get(context)
        .and_then(|c| c.ca_fingerprint.as_deref())
        .map(Fingerprint::parse)
        .transpose()?;
    if pinned == Some(ca) {
        Ok(())
    } else {
        Err(context_changed())
    }
}

/// Two credentials of the same sign-in: one refreshing the other.
fn same_login(a: &Credential, b: &Credential) -> bool {
    match (a, b) {
        (
            Credential::Oidc {
                issuer: i1,
                principal_id: p1,
                ..
            },
            Credential::Oidc {
                issuer: i2,
                principal_id: p2,
                ..
            },
        ) => i1 == i2 && p1 == p2,
        (Credential::Token { token: t1 }, Credential::Token { token: t2 }) => t1 == t2,
        _ => false,
    }
}

fn context_changed() -> CliError {
    CliError::Client {
        message: "the context was signed in again during this command; run it again".to_owned(),
        exit: crate::exit::ERROR,
    }
}

/// `--timeout` passed before the server answered: exit 7, like an unreachable server.
fn timed_out(t: Duration) -> CliError {
    CliError::Connect(format!("the call timed out after {} s", t.as_secs_f64()))
}

fn endpoint(uri: &str) -> Result<Endpoint, CliError> {
    Endpoint::from_shared(uri.to_owned())
        .map_err(|_| CliError::Usage(format!("invalid server address `{uri}`")))
}

/// The `fort.v1.ErrorDetail` of a status, if it carries one.
pub(crate) fn error_detail(s: &Status) -> Option<ErrorDetail> {
    let rpc = tonic_types::pb::Status::decode(s.details()).ok()?;
    rpc.details
        .iter()
        .find(|a| a.type_url == ERROR_DETAIL_TYPE_URL)
        .and_then(|a| ErrorDetail::decode(a.value.as_slice()).ok())
}

fn token_expired(s: &Status) -> bool {
    s.code() == Code::Unauthenticated
        && error_detail(s).is_some_and(|d| d.code == i32::from(ErrorCode::TokenExpired))
}

/// A server error as a [`CliError`]: the detail's safe message, or a fixed text for the code.
pub(crate) fn status_error(s: &Status) -> CliError {
    let detail = error_detail(s);
    // fort-api answers an over-size request RESOURCE_EXHAUSTED + PAYLOAD_TOO_LARGE: invalid
    // input (exit 6), not "unavailable" (exit 7); its own error model treats the two codes alike.
    // RATE_LIMITED, or no typed detail, stays RESOURCE_EXHAUSTED (exit 7).
    let too_large = s.code() == Code::ResourceExhausted
        && detail
            .as_ref()
            .is_some_and(|d| d.code == i32::from(ErrorCode::PayloadTooLarge));
    let code = if too_large {
        Code::OutOfRange
    } else {
        s.code()
    };
    let message = match detail {
        Some(d) if d.reason == REMOVAL_REASON => removal_text(&d),
        Some(d) if !d.message.is_empty() => d.message,
        _ => fixed_text(s.code()).to_owned(),
    };
    CliError::Rpc { code, message }
}

/// `ErrorDetail.reason` of an apply that removes a project without `allow_removals` (API-012).
const REMOVAL_REASON: &str = "project_removal_not_confirmed";

/// The refusal as CLI text: each project with the violation's description (its agent count),
/// then the flag that confirms it. `--yes` is not the flag.
fn removal_text(d: &ErrorDetail) -> String {
    let mut text = if d.field_violations.is_empty() {
        d.message.clone()
    } else {
        let lines = d.field_violations.iter().map(|v| {
            let name = v.field.strip_prefix("projects/").unwrap_or(&v.field);
            format!("\n  {name}: {}", v.description)
        });
        std::iter::once("this apply would remove:".to_owned())
            .chain(lines)
            .collect()
    };
    text.push_str("\nadd --allow-removals to apply it (--yes does not confirm a removal)");
    text
}

fn fixed_text(code: Code) -> &'static str {
    match code {
        Code::Unauthenticated => "not signed in, or the credential expired; run `fort login`",
        Code::PermissionDenied => "permission denied",
        Code::NotFound => "not found",
        Code::InvalidArgument | Code::FailedPrecondition | Code::OutOfRange => "invalid request",
        Code::AlreadyExists | Code::Aborted => "conflict",
        Code::Unavailable | Code::ResourceExhausted => "the Fort API is unavailable",
        Code::DeadlineExceeded => "the call timed out",
        Code::Unimplemented => "the server does not implement this call",
        _ => "the server answered an error",
    }
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;

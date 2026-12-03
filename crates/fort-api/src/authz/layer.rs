//! [`AuthzLayer`] and its per-request admission (design/06 §2.6).

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use fort_authn::local::VerifiedLocalCaller;
use fort_authn::peercred::{AdmittedPeer, PeerCred};
use fort_authn::{Authenticator, AuthnError, RequestCredentials};
use fort_core::identity::{AuthVia, AuthzTarget, Caller, Permission, PermissionCheck};
use fort_proto::v1::MissingPermission;
use hyper::body::{Body as HttpBody, Bytes};
use tonic::body::Body;
use tonic::codegen::http;
use tonic::transport::server::TcpConnectInfo;
use tower::{Layer, Service};
use ulid::Ulid;

use super::body::{BoxError, FirstFrame, Prefixed, read_first_frame};
use super::denials::DenialLog;
use super::scope::{Resolution, ScopeLookup, resolve};
use super::types::{CallContext, MethodRule, ResolvedScope, RulePermission, Transport};
use super::{DeferredAuthz, decode, normalize, rpc_name, rule_for, scope_text};
use crate::error::ApiError;
use crate::services::http::ApiMetrics;

/// Which listener a router serves (design/18 §3). Only the console's entry accepts a
/// verified local caller; `api.listen` and the admin socket refuse one (CON-004).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Entry {
    /// `api.listen` and the admin socket.
    Network,
    /// The console's in-process API.
    Console,
}

/// What the layer checks against; built once by [`crate::router`].
pub struct Shared {
    /// Which listener this serves.
    pub(crate) entry: Entry,
    /// Resolves the caller (design/05 §2.8).
    pub authn: Arc<dyn Authenticator>,
    /// Decides permissions (RBAC-002).
    pub authz: Arc<dyn PermissionCheck>,
    /// Finds the project behind an id.
    pub scopes: Arc<dyn ScopeLookup>,
    /// Counts and ledgers denials.
    pub denials: Arc<DenialLog>,
    /// Request metrics.
    pub metrics: Arc<ApiMetrics>,
    /// `api.max_request_bytes`.
    pub request_limit: usize,
    /// `api.max_bundle_bytes` (`ValidateBundle`, `DiffBundle`, `ApplyBundle`, `BeginApplyStepUp`).
    pub bundle_limit: usize,
}

/// The RPCs whose request may carry a whole bundle (API-009).
const BUNDLE_RPCS: [&str; 4] = [
    "/fort.v1.PolicyService/ValidateBundle",
    "/fort.v1.PolicyService/DiffBundle",
    "/fort.v1.PolicyService/ApplyBundle",
    "/fort.v1.PolicyService/BeginApplyStepUp",
];

impl Shared {
    fn limit_for(&self, path: &str) -> usize {
        if BUNDLE_RPCS.contains(&path) {
            self.bundle_limit
        } else {
            self.request_limit
        }
    }
}

/// Wraps a router in [`AuthzService`].
#[derive(Clone)]
pub struct AuthzLayer {
    shared: Arc<Shared>,
}

impl AuthzLayer {
    /// The layer over `shared`.
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }
}

impl<S> Layer<S> for AuthzLayer {
    type Service = AuthzService<S>;

    fn layer(&self, inner: S) -> AuthzService<S> {
        AuthzService {
            inner,
            shared: self.shared.clone(),
        }
    }
}

/// The router behind the authz checks.
#[derive(Clone)]
pub struct AuthzService<S> {
    inner: S,
    shared: Arc<Shared>,
}

type BoxFuture<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;

impl<S, B> Service<http::Request<B>> for AuthzService<S>
where
    S: Service<http::Request<Body>, Response = http::Response<Body>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Infallible>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        let shared = self.shared.clone();
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move {
            let started = Instant::now();
            let path = req.uri().path().to_owned();
            let metrics = shared.metrics.clone();
            let record = move |code: tonic::Code| {
                metrics.request(&path, code, started.elapsed().as_secs_f64());
            };
            match admit(&shared, req).await {
                Ok(req) => {
                    let Ok(resp) = inner.call(req).await;
                    Ok(normalize::normalize(resp, record))
                }
                Err(e) => {
                    record(e.code());
                    Ok(normalize::refusal(&e))
                }
            }
        })
    }
}

/// The caller's transport, from the connection info tonic inserted, and for the admin socket
/// the peer's supplementary groups.
fn transport(ext: &http::Extensions) -> Result<(Transport, Vec<u32>), ApiError> {
    if let Some(peer) = ext
        .get::<TcpConnectInfo>()
        .and_then(TcpConnectInfo::remote_addr)
    {
        return Ok((Transport::Tcp { peer }, Vec::new()));
    }
    // Only a socket connection that `serve_admin` admitted carries an `AdmittedPeer`; any other
    // socket peer is refused (M0 L-L3, AUTH-013).
    let AdmittedPeer { cred, groups } = ext
        .get::<AdmittedPeer>()
        .cloned()
        .ok_or(ApiError::Unauthenticated)?;
    let PeerCred { uid, gid, pid } = cred;
    Ok((Transport::AdminSocket { uid, gid, pid }, groups))
}

/// The one `authorization` value (design/05 §2.8): none is `Missing`; two or more, or one that
/// is not text, is `Malformed`, so a valid bearer cannot ride along with another credential.
fn one_authorization(headers: &http::HeaderMap) -> Result<&str, ApiError> {
    let mut all = headers.get_all(http::header::AUTHORIZATION).iter();
    let first = all.next().ok_or(ApiError::Authn(AuthnError::Missing))?;
    if all.next().is_some() {
        return Err(ApiError::Authn(AuthnError::Malformed));
    }
    first
        .to_str()
        .map_err(|_| ApiError::Authn(AuthnError::Malformed))
}

async fn authenticate(
    sh: &Shared,
    headers: &http::HeaderMap,
    ext: &http::Extensions,
    transport: Transport,
    groups: &[u32],
) -> Result<Caller, ApiError> {
    // A caller fort-authn verified from a local session (design/18 §3). Only the console's own
    // entry takes one, never beside another credential, and only as a local session.
    if let Some(local) = ext.get::<Arc<VerifiedLocalCaller>>() {
        let caller = local.caller();
        let accepted = sh.entry == Entry::Console
            && !headers.contains_key(http::header::AUTHORIZATION)
            && matches!(caller.via, AuthVia::LocalSession { .. });
        return if accepted {
            Ok(caller.clone())
        } else {
            Err(ApiError::Unauthenticated)
        };
    }
    let creds = match transport {
        Transport::Tcp { peer } => RequestCredentials::Bearer {
            header: one_authorization(headers)?,
            peer,
        },
        Transport::AdminSocket { uid, gid, pid } => RequestCredentials::UnixPeer {
            uid,
            gid,
            pid,
            groups,
        },
    };
    sh.authn.authenticate(&creds).await.map_err(ApiError::Authn)
}

/// For a unary or server-stream call, nothing may follow the one message.
async fn expect_end<B>(body: &mut B) -> Result<(), ApiError>
where
    B: HttpBody<Data = Bytes> + Unpin,
{
    loop {
        match std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await {
            None => return Ok(()),
            Some(Ok(f)) if f.data_ref().is_none_or(Bytes::is_empty) => {}
            Some(_) => return Err(ApiError::invalid("", "a unary call carries one message")),
        }
    }
}

async fn admit<B>(sh: &Shared, req: http::Request<B>) -> Result<http::Request<Body>, ApiError>
where
    B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    let rule = rule_for(req.uri().path()).ok_or(ApiError::UnknownMethod)?;
    let (transport, groups) = transport(req.extensions())?;
    let (mut parts, mut body) = req.into_parts();
    // Authenticate before reading any body, so an unauthenticated client cannot hold a request
    // buffer open by withholding END_STREAM (only `none` RPCs are read anonymously, and they
    // are unary, under the server deadline).
    let caller = match rule.permission {
        RulePermission::None => None,
        RulePermission::StepUp => return Err(ApiError::Forbidden(Vec::new())),
        _ => Some(Arc::new(
            authenticate(sh, &parts.headers, &parts.extensions, transport, &groups).await?,
        )),
    };
    let limit = sh.limit_for(rule.path);
    let first: FirstFrame = read_first_frame(&mut body, limit).await?;
    if !rule.client_streaming {
        if !first.rest.is_empty() {
            return Err(ApiError::invalid("", "a unary call carries one message"));
        }
        expect_end(&mut body).await?;
    }
    let msg = decode::message(rule.request_type, first.message())?;
    let scope = match (rule.permission, &caller) {
        (RulePermission::Perm(perm), Some(caller)) => {
            let target = if rule.scope.field.is_empty() {
                String::new()
            } else {
                decode::field(&msg, rule.scope.field)?
            };
            let scope = authorize(sh, rule, perm, caller, &target).await?;
            if scope == ResolvedScope::Deferred {
                parts.extensions.insert(DeferredAuthz::new(
                    caller.clone(),
                    sh.authz.clone(),
                    sh.denials.clone(),
                    rpc_name(rule.path),
                ));
            }
            scope
        }
        _ => ResolvedScope::None,
    };
    parts.extensions.insert(CallContext {
        caller,
        rule,
        scope,
        trace_id: Ulid::generate(),
        transport,
    });
    let body = Prefixed::new(first, body, limit)?;
    Ok(http::Request::from_parts(parts, Body::new(body)))
}

/// `MissingPermission.scope` as the caller may see it (API-010): built only from what the
/// caller sent, never from a lookup, so a missing object and an existing forbidden one get the
/// same answer. A project named in the request is shown as given; a scope derived from an
/// object (agent, tool server, approval, challenge, stream, binding id) is not shown, and
/// `object` names the object instead.
fn public_scope(rule: &MethodRule, target: &str, resolved: Option<AuthzTarget>) -> String {
    use fort_proto::v1::ScopeSource as S;
    match rule.scope.source {
        S::Project | S::List | S::ProjectOrGlobal if !target.is_empty() => {
            format!("project:{target}")
        }
        S::Global | S::None | S::ProjectOrGlobal => resolved.map(scope_text).unwrap_or_default(),
        S::LedgerStream if matches!(target, "system" | "gateway") => "global".to_owned(),
        S::Binding => "global".to_owned(),
        _ => String::new(),
    }
}

/// The scope source's object kind, for `MissingPermission.object`.
fn object(rule: &MethodRule, target: &str) -> String {
    use fort_proto::v1::ScopeSource as S;
    let kind = match rule.scope.source {
        S::Project | S::List => "project",
        S::ProjectOrGlobal if !target.is_empty() => "project",
        S::Agent => "agent",
        S::ToolServer => "tool server",
        S::Approval => "approval",
        S::StepUpChallenge => "challenge",
        S::LedgerStream => "stream",
        S::Binding | S::RoleBindingId => "binding",
        _ => "system",
    };
    if target.is_empty() {
        kind.to_owned()
    } else {
        format!("{kind} {target}")
    }
}

async fn authorize(
    sh: &Shared,
    rule: &MethodRule,
    perm: Permission,
    caller: &Caller,
    target: &str,
) -> Result<ResolvedScope, ApiError> {
    let deny = |t: Option<AuthzTarget>| {
        // The ledger keeps the real scope; the caller sees only what it sent (API-010).
        let real = t.map(scope_text).unwrap_or_default();
        sh.denials.record(caller, &rpc_name(rule.path), perm, &real);
        ApiError::Forbidden(vec![MissingPermission {
            permission: perm.as_str().to_owned(),
            scope: public_scope(rule, target, t),
            object: object(rule, target),
        }])
    };
    match resolve(rule, target, sh.scopes.as_ref()).await? {
        // API-010: only a global holder learns that the object does not exist.
        Resolution::Missing if sh.authz.check(caller, perm, AuthzTarget::System) => {
            Err(ApiError::NotFound)
        }
        Resolution::Missing => Err(deny(None)),
        Resolution::List(filter) => {
            let set = sh.authz.allowed_projects(caller, perm);
            match filter {
                Some(p) if !set.contains(&p) => Err(deny(Some(AuthzTarget::Project(p)))),
                _ => Ok(ResolvedScope::List(set)),
            }
        }
        Resolution::Deferred => Ok(ResolvedScope::Deferred),
        Resolution::Target(t) if sh.authz.check(caller, perm, t) => Ok(ResolvedScope::Target(t)),
        Resolution::Target(t) => Err(deny(Some(t))),
    }
}

//! The world the end-to-end tests run in.

use std::convert::Infallible;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use fort_api::ApiError;
use fort_api::authz::ScopeLookup;
use fort_authn::{OidcAuthenticator, OidcSettings};
use fort_config::DaemonConfig;
use fort_config::auth::AuthConfig;
use fort_config::console::ConsoleConfig;
use fort_core::clock::{Clock, SystemClock};
use fort_core::identity::{
    AuthzTarget, BindingId, Caller, CallerPrincipal, Permission, PermissionCheck, PrincipalId,
    ProjectSet, Scope,
};
use fort_core::toolhost::ToolServerId;
use fort_core::{AgentId, ApprovalId, ChallengeId, ProjectId};
use fort_store::types::OrgId;
use fort_testkit::idp::FakeIdp;
use fort_testkit::{FakeLedger, FakeStore, TestClock};
use hyper::body::{Body as HttpBody, Bytes, Frame};
use serde_json::json;
use tonic::body::Body;
use tonic::codegen::http::{self, HeaderValue};
use tower::{Layer as _, ServiceExt as _};

use crate::{ApiService, ConsoleDeps, ConsoleMetrics, ConsoleService, Limits, console_service};

/// The listener limits the served tests use: the API's default stream cap.
pub(crate) const LIMITS: Limits = Limits {
    max_concurrent_streams: 256,
    max_connections: crate::MAX_CONNECTIONS,
    idle_timeout: crate::IDLE_TIMEOUT,
};

/// How a world is set up.
pub(crate) struct Opts {
    pub(crate) bearer: &'static str,
    pub(crate) audience: Option<&'static str>,
    pub(crate) console_client: Option<&'static str>,
    pub(crate) secret: Option<&'static str>,
    pub(crate) stub_api: bool,
    pub(crate) idle: &'static str,
    pub(crate) max: &'static str,
    pub(crate) max_sessions: u32,
    /// `console.max_sessions_per_principal`; `None` = `max_sessions`, so a world's tests are
    /// bound only by the global rule unless they ask for a cap.
    pub(crate) per_principal: Option<u32>,
    /// `console.login_rate_limit`; high by default so no test is limited unless it asks.
    pub(crate) login_limit: u32,
    /// `[auth.local] enabled`: a real `LocalAuth` over the world's store (design/18).
    pub(crate) local: bool,
    /// Whether an OIDC issuer is configured; `false` makes a local-only console.
    pub(crate) oidc: bool,
}

impl Opts {
    /// A world with `console.max_sessions_per_principal = cap` and the default global limit.
    pub(crate) fn with_cap(cap: u32) -> Self {
        Self {
            per_principal: Some(cap),
            ..Self::default()
        }
    }
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            bearer: "id_token",
            audience: None,
            console_client: None,
            secret: None,
            stub_api: false,
            idle: "30m",
            max: "12h",
            max_sessions: 1000,
            per_principal: None,
            login_limit: u32::MAX,
            local: false,
            oidc: true,
        }
    }
}

/// What reached the API behind the console.
#[derive(Default)]
pub(crate) struct ApiLog {
    pub(crate) calls: AtomicUsize,
    pub(crate) authorizations: Mutex<Vec<Vec<String>>>,
}

/// A grant table: who holds which permission (everywhere).
#[derive(Default)]
pub(crate) struct Grants {
    pub(crate) held: Mutex<Vec<(PrincipalId, Permission)>>,
    pub(crate) seen: Mutex<Vec<PrincipalId>>,
    /// Every caller checked, whole.
    pub(crate) callers: Mutex<Vec<Caller>>,
}

impl PermissionCheck for Grants {
    fn check(&self, caller: &Caller, perm: Permission, _target: AuthzTarget) -> bool {
        let CallerPrincipal::Principal { id, .. } = caller.principal else {
            return false;
        };
        self.seen.lock().unwrap().push(id);
        self.callers.lock().unwrap().push(caller.clone());
        self.held.lock().unwrap().contains(&(id, perm))
    }

    fn allowed_projects(&self, _caller: &Caller, _perm: Permission) -> ProjectSet {
        ProjectSet::Some(std::collections::BTreeSet::new())
    }
}

/// Every resource is in one project.
pub(crate) struct OneProject(pub(crate) ProjectId);

#[async_trait]
impl ScopeLookup for OneProject {
    async fn project(&self, _id_or_name: &str) -> Result<Option<ProjectId>, ApiError> {
        Ok(Some(self.0))
    }
    async fn agent(&self, _id: AgentId) -> Result<Option<ProjectId>, ApiError> {
        Ok(Some(self.0))
    }
    async fn tool_server(&self, _id: ToolServerId) -> Result<Option<ProjectId>, ApiError> {
        Ok(Some(self.0))
    }
    async fn approval(&self, _id: ApprovalId) -> Result<Option<ProjectId>, ApiError> {
        Ok(Some(self.0))
    }
    async fn challenge(&self, _id: ChallengeId) -> Result<Option<ProjectId>, ApiError> {
        Ok(Some(self.0))
    }
    async fn binding(&self, _id: BindingId) -> Result<Option<Scope>, ApiError> {
        Ok(None)
    }
    fn invalidate(&self) {}
}

/// A body that sends `first` and then stays open until it is dropped.
pub(crate) struct OpenBody(Option<Bytes>);

impl OpenBody {
    /// `first`, then open forever.
    pub(crate) fn new(first: &str) -> Self {
        Self(Some(Bytes::copy_from_slice(first.as_bytes())))
    }
}

impl HttpBody for OpenBody {
    type Data = Bytes;
    type Error = tonic::Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, tonic::Status>>> {
        match self.0.take() {
            Some(b) => Poll::Ready(Some(Ok(Frame::data(b)))),
            None => Poll::Pending,
        }
    }
}

/// The stub API of the stream tests: `WatchApprovals` answers one message and stays open;
/// every other call answers OK, trailers-only.
fn stub_api() -> ApiService {
    let svc = tower::service_fn(|req: http::Request<Body>| async move {
        let watch = req.uri().path() == "/fort.v1.ApprovalService/WatchApprovals";
        let mut resp = if watch {
            let first = Bytes::from_static(&[0, 0, 0, 0, 0]);
            http::Response::new(Body::new(OpenBody(Some(first))))
        } else {
            let mut r = http::Response::new(Body::empty());
            r.headers_mut()
                .insert("grpc-status", HeaderValue::from_static("0"));
            r
        };
        resp.headers_mut()
            .insert("content-type", HeaderValue::from_static("application/grpc"));
        Ok::<_, Infallible>(resp)
    });
    tower::util::BoxCloneService::new(svc)
}

/// Counts and records every request that reaches `inner`.
fn logged(inner: ApiService, log: Arc<ApiLog>) -> ApiService {
    let svc = tower::service_fn(move |req: http::Request<Body>| {
        let (inner, log) = (inner.clone(), log.clone());
        async move {
            log.calls.fetch_add(1, Ordering::SeqCst);
            let auth = req
                .headers()
                .get_all("authorization")
                .iter()
                .map(|v| v.to_str().unwrap_or_default().to_owned())
                .collect();
            log.authorizations.lock().unwrap().push(auth);
            inner.oneshot(req).await
        }
    });
    tower::util::BoxCloneService::new(svc)
}

/// The world.
pub(crate) struct World {
    pub(crate) idp: FakeIdp,
    pub(crate) clock: Arc<TestClock>,
    pub(crate) ledger: Arc<FakeLedger>,
    pub(crate) store: Arc<FakeStore>,
    pub(crate) grants: Arc<Grants>,
    pub(crate) api: Arc<ApiLog>,
    pub(crate) direct: ApiService,
    pub(crate) metrics: Arc<ConsoleMetrics>,
    pub(crate) console: ConsoleService,
    pub(crate) dir: PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The `[auth]` of a world: one default issuer `corp` at the fake IdP.
pub(crate) fn auth_config(idp: &FakeIdp, o: &Opts) -> AuthConfig {
    let mut issuer = json!({
        "name": "corp", "issuer": idp.issuer(), "client_id": "fort", "default": true,
        "bearer": o.bearer, "allow_insecure_http": true, "scopes": ["openid", "email"],
    });
    if let Some(a) = o.audience {
        issuer["audience"] = json!(a);
    }
    let mut c = AuthConfig::default();
    c.oidc.issuers.push(serde_json::from_value(issuer).unwrap());
    c
}

/// A console config for a world.
pub(crate) fn console_config(o: &Opts, secret: Option<PathBuf>) -> ConsoleConfig {
    let mut c: ConsoleConfig = serde_json::from_value(json!({
        "enabled": true, "session_idle": o.idle, "session_max": o.max,
        "max_sessions": o.max_sessions,
        "max_sessions_per_principal": o.per_principal.unwrap_or(o.max_sessions),
        "login_rate_limit": o.login_limit,
    }))
    .unwrap();
    c.oidc.client_id = o.console_client.map(str::to_owned);
    c.oidc.client_secret_file = secret;
    c
}

pub(crate) async fn world(o: Opts) -> World {
    world_confirm(o, None).await
}

/// What a [`Prep`] may use of the world being built.
pub(crate) struct Parts<'a> {
    pub(crate) store: &'a Arc<FakeStore>,
    pub(crate) clock: &'a Arc<TestClock>,
    pub(crate) local: Option<&'a Arc<fort_authn::local::LocalAuth>>,
    pub(crate) grants: &'a Arc<Grants>,
}

/// Extra wiring of the API behind the console (a real approval book, say): it may change `deps`
/// and returns the local confirmation backend, if it builds one.
#[async_trait]
pub(crate) trait Prep: Send + Sync {
    async fn prepare(
        &self,
        parts: &Parts<'_>,
        deps: &mut fort_api::ApiDeps,
    ) -> Option<Arc<dyn fort_authn::local::LocalConfirmation>>;
}

/// [`world`] with a local confirmation backend (design/18 §4) behind the confirm routes.
pub(crate) async fn world_confirm(
    o: Opts,
    confirm: Option<Arc<dyn fort_authn::local::LocalConfirmation>>,
) -> World {
    world_with(o, confirm, None).await
}

/// [`world`] with an apply confirmation backend (design/18 §4, M08h5) behind its routes.
pub(crate) async fn world_apply(
    o: Opts,
    apply: Option<Arc<dyn fort_authn::local::LocalApplyConfirmation>>,
) -> World {
    build(o, None, apply, None).await
}

/// [`world_confirm`], with the API's wiring prepared by `prep` before the console is built.
pub(crate) async fn world_with(
    o: Opts,
    confirm: Option<Arc<dyn fort_authn::local::LocalConfirmation>>,
    prep: Option<&dyn Prep>,
) -> World {
    build(o, confirm, None, prep).await
}

async fn build(
    o: Opts,
    confirm: Option<Arc<dyn fort_authn::local::LocalConfirmation>>,
    apply_confirm: Option<Arc<dyn fort_authn::local::LocalApplyConfirmation>>,
    prep: Option<&dyn Prep>,
) -> World {
    let idp = FakeIdp::start().await.unwrap();
    let client = o.console_client.unwrap_or("fort");
    idp.set_code_clients(&["fort", client]);
    idp.set_login_subject(Some("alice"));
    let dir = std::env::temp_dir().join(format!("fort-console-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let secret = o.secret.map(|s| {
        use std::os::unix::fs::PermissionsExt as _;
        idp.require_client_secret(client, s);
        let p = dir.join("secret");
        std::fs::write(&p, format!("{s}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    });
    let mut auth = auth_config(&idp, &o);
    if !o.oidc {
        auth.oidc.issuers.clear();
    }
    auth.local.enabled = o.local;
    let config = console_config(&o, secret);
    let mut oidc = OidcSettings::from_config(&auth).unwrap();
    crate::console_audience(&config, &auth, &mut oidc);
    let clock = Arc::new(TestClock::new(SystemClock.now()));
    let store = Arc::new(FakeStore::new());
    let authn: Arc<dyn fort_authn::Authenticator> = if o.oidc {
        let authn =
            OidcAuthenticator::new(oidc.clone(), store.clone(), clock.clone(), OrgId::default());
        let authn = Arc::new(authn.unwrap());
        assert_eq!(authn.refresh_all().await, 1);
        authn
    } else {
        Arc::new(super::local_world::Nobody)
    };
    let local = o.local.then(|| {
        let caps = (o.max_sessions, o.per_principal.unwrap_or(o.max_sessions));
        super::local_world::local_auth(&dir, store.clone(), clock.clone(), caps)
    });
    let ledger = Arc::new(FakeLedger::new());
    let grants = Arc::new(Grants::default());
    let project = ProjectId::from_ulid(ulid::Ulid::generate());
    let daemon = Arc::new(DaemonConfig::default());
    let mut api_deps = fort_api::ApiDeps::new(
        daemon.clone(),
        authn.clone(),
        grants.clone(),
        Arc::new(OneProject(project)),
        ledger.clone(),
        clock.clone(),
    );
    let confirm = match prep {
        Some(p) => {
            let parts = Parts {
                store: &store,
                clock: &clock,
                local: local.as_ref(),
                grants: &grants,
            };
            p.prepare(&parts, &mut api_deps).await.or(confirm)
        }
        None => confirm,
    };
    let deadline = fort_api::server::DeadlineLayer::new(
        daemon.api.clone(),
        fort_api::DEFAULT_PROBE_RUN_TIMEOUT,
        api_deps.metrics.clone(),
    );
    let direct =
        tower::util::BoxCloneService::new(deadline.layer(fort_api::server::api_routes(&api_deps)));
    // The console reaches the API through its own entry, as fortd wires it (design/18 §3).
    let console_api = tower::util::BoxCloneService::new(
        fort_api::server::DeadlineLayer::new(
            daemon.api.clone(),
            fort_api::DEFAULT_PROBE_RUN_TIMEOUT,
            api_deps.metrics.clone(),
        )
        .layer(fort_api::server::console_routes(&api_deps)),
    );
    let inner = if o.stub_api { stub_api() } else { console_api };
    let api = Arc::new(ApiLog::default());
    let metrics = Arc::new(ConsoleMetrics::default());
    let deps = ConsoleDeps {
        config,
        auth,
        oidc,
        verifier: authn,
        ledger: ledger.clone(),
        clock: clock.clone(),
        metrics: metrics.clone(),
        local,
        confirm,
        apply_confirm,
    };
    let console = console_service(deps, logged(inner, api.clone())).unwrap();
    World {
        idp,
        clock,
        ledger,
        store,
        grants,
        api,
        direct,
        metrics,
        console,
        dir,
    }
}

impl World {
    /// Moves the console's clock and the IdP's clock forward together.
    pub(crate) fn advance(&self, d: Duration) {
        self.clock.advance(d);
        self.idp.advance(d);
    }

    pub(crate) fn api_calls(&self) -> usize {
        self.api.calls.load(Ordering::SeqCst)
    }
}

/// The tokens fortd holds for the session with cookie value `cookie`.
pub(crate) async fn held_tokens(w: &World, cookie: &str) -> Vec<String> {
    let e = w
        .console
        .guard
        .sessions
        .lookup(&crate::rand::sha256(cookie.as_bytes()))
        .unwrap();
    let crate::session::Credential::Oidc(t) = &e.cred else {
        return Vec::new();
    };
    let t = t.lock().await;
    let mut out = vec![t.bearer.as_str().to_owned()];
    out.extend(t.id_token.iter().map(|x| x.as_str().to_owned()));
    out.extend(t.refresh_token.iter().map(|x| x.as_str().to_owned()));
    out
}

/// The principal of the session with cookie value `cookie`.
pub(crate) fn session_principal(w: &World, cookie: &str) -> fort_core::identity::PrincipalId {
    let sha = crate::rand::sha256(cookie.as_bytes());
    w.console.guard.sessions.lookup(&sha).unwrap().principal
}

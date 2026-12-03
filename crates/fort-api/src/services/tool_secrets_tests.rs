//! `ToolService`'s secret RPCs through `router()`, over the real `SealedSecrets` on `FakeStore`
//! with a test KEK and the production `SecretLedger`.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};

use fort_core::ledger::Via;
use fort_core::toolhost::{SecretKind, SecretMeta, SecretName};
use fort_proto::v1::{
    DeleteToolSecretRequest, DeleteToolSecretResponse, ListToolSecretsRequest,
    ListToolSecretsResponse, PutToolSecretRequest, PutToolSecretResponse, ToolSecretHeader,
    ToolSecretKind, put_tool_secret_request,
};
use fort_store::repos::{LedgerOutboxRepo, ToolSecretRepo};
use fort_store::types::RequestKey;
use fort_toolhost::{FileKek, SealedSecrets, SecretError, SecretRecords, SecretValue, ToolSecrets};

use super::*;
use crate::authz::ScopeLookup;
use crate::authz::layer_tests::{frame, raw};
use crate::services::tool_secrets::{SecretLedger, ToolSecretApi};

const VALUE: &[u8] = b"hunter2-super-secret-value-0123456789";
const OTHER: &[u8] = b"another-secret-value-abcdefghijklmn";
const RID: &str = "6f1c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a90";
const PUT: &str = "/fort.v1.ToolService/PutToolSecret";

struct Ir(Option<Arc<PolicyIr>>);

impl ActiveIr for Ir {
    fn active_ir(&self) -> Option<Arc<PolicyIr>> {
        self.0.clone()
    }
}

/// The shared IR fixture's project `sre`, as project `alpha`: tool server `ops` uses
/// `prod-kube-token` and `grafana-token`, and `registry_auth` as given.
fn ir(registry: Option<&str>) -> Arc<PolicyIr> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fort-warden-policy/tests/vectors/decisions/example-a.ir.json"
    );
    let mut ir: PolicyIr = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let alpha = ProjectName::new("alpha").unwrap();
    let mut p = ir
        .projects
        .remove(&ProjectName::new("sre").unwrap())
        .unwrap();
    p.name = alpha.clone();
    for t in p.tool_servers.values_mut() {
        t.registry_auth = registry.map(|r| SecretName::new(r).unwrap());
    }
    ir.projects.insert(alpha, p);
    Arc::new(ir)
}

/// The store's put, made flaky: it can hold until released, and can fail before or after writing.
struct Flaky {
    inner: Arc<dyn ToolSecrets>,
    puts: AtomicUsize,
    fail_before_write: Mutex<bool>,
    fail_after_write: Mutex<bool>,
    hold: Mutex<Option<Arc<tokio::sync::Notify>>>,
}

#[async_trait]
impl ToolSecrets for Flaky {
    async fn put(
        &self,
        project: &ProjectId,
        name: &SecretName,
        kind: SecretKind,
        value: SecretValue,
        by: &ActorRef,
    ) -> Result<SecretMeta, SecretError> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        let hold = self.hold.lock().unwrap().clone();
        if let Some(h) = hold {
            h.notified().await;
        }
        let r = self.inner.put(project, name, kind, value, by).await;
        if *self.fail_after_write.lock().unwrap() {
            return Err(SecretError::Store);
        }
        r
    }

    async fn put_recorded(
        &self,
        project: &ProjectId,
        name: &SecretName,
        kind: SecretKind,
        value: SecretValue,
        by: &ActorRef,
        request: &RequestKey,
    ) -> Result<SecretMeta, SecretError> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        let hold = self.hold.lock().unwrap().clone();
        if let Some(h) = hold {
            h.notified().await;
        }
        if *self.fail_before_write.lock().unwrap() {
            return Err(SecretError::Store);
        }
        let r = self
            .inner
            .put_recorded(project, name, kind, value, by, request)
            .await;
        if *self.fail_after_write.lock().unwrap() {
            return Err(SecretError::Store);
        }
        r
    }

    fn fingerprint(
        &self,
        by: &ActorRef,
        project: &ProjectId,
        name: &SecretName,
        kind: SecretKind,
        value: &SecretValue,
    ) -> Result<([u8; 32], fort_toolhost::KekId), SecretError> {
        self.inner.fingerprint(by, project, name, kind, value)
    }

    async fn list(&self, p: &ProjectId) -> Result<Vec<SecretMeta>, SecretError> {
        self.inner.list(p).await
    }

    async fn delete(
        &self,
        p: &ProjectId,
        n: &SecretName,
        by: &ActorRef,
    ) -> Result<(), SecretError> {
        self.inner.delete(p, n, by).await
    }

    async fn reveal(
        &self,
        _: &ProjectId,
        _: &SecretName,
        _: &fort_toolhost::RevealKey,
    ) -> Result<(SecretValue, u32), SecretError> {
        // No test reveals; only the container builder may (TLH-014).
        Err(SecretError::NotFound)
    }
}

/// The secret RPCs over `w`'s store, with a fresh in-memory record (a restarted fortd) and the
/// same KEK.
fn secrets_over(w: &World, ir: Option<Arc<PolicyIr>>) -> (ToolSecretApi, Arc<Flaky>) {
    secrets_with(w, ir, w.store.clone(), 7)
}

/// [`secrets_over`] reading request records from `records`, under KEK `[kek; 32]`.
fn secrets_with(
    w: &World,
    ir: Option<Arc<PolicyIr>>,
    records: Arc<dyn fort_store::repos::ApiRequestRepo>,
    kek: u8,
) -> (ToolSecretApi, Arc<Flaky>) {
    let kek = Arc::new(FileKek::from_test_bytes(&[kek; 32]));
    let ledger = Arc::new(SecretLedger::new(Arc::new(SystemClock)));
    let sealed = SealedSecrets::new(w.store.clone(), kek, ledger);
    let flaky = Arc::new(Flaky {
        inner: Arc::new(sealed),
        puts: AtomicUsize::new(0),
        fail_before_write: Mutex::new(false),
        fail_after_write: Mutex::new(false),
        hold: Mutex::new(None),
    });
    let api = ToolSecretApi::new(
        flaky.clone(),
        Arc::new(Ir(ir)),
        w.store.clone(),
        records,
        Arc::new(SystemClock),
        OrgId::default(),
    );
    (api, flaky)
}

/// `world()` with the secret RPCs wired, `tools:read` and `tools:manage` on `alpha`.
async fn secrets(ir: Option<Arc<PolicyIr>>) -> (World, Arc<Flaky>) {
    let mut w = world().await;
    w.grant(Permission::ToolsRead, &["alpha"]).await;
    w.grant(Permission::ToolsManage, &["alpha"]).await;
    let (api, flaky) = secrets_over(&w, ir);
    w.deps.tool_secrets = Some(api);
    (w, flaky)
}

fn header(name: &str, kind: ToolSecretKind, rid: &str) -> PutToolSecretRequest {
    PutToolSecretRequest {
        part: Some(put_tool_secret_request::Part::Header(ToolSecretHeader {
            project: "alpha".into(),
            name: name.into(),
            kind: kind.into(),
            request_id: rid.into(),
        })),
    }
}

fn chunk(b: &[u8]) -> PutToolSecretRequest {
    PutToolSecretRequest {
        part: Some(put_tool_secret_request::Part::Chunk(b.to_vec().into())),
    }
}

async fn put_frames(
    deps: &ApiDeps,
    msgs: &[PutToolSecretRequest],
) -> Result<PutToolSecretResponse, Status> {
    let frames: Vec<u8> = msgs.iter().flat_map(frame).collect();
    let resp = router(deps)
        .oneshot(raw(PUT, frames, Some("Bearer 1")))
        .await
        .unwrap();
    messages::<PutToolSecretResponse>(resp)
        .await
        .map(|mut m| m.remove(0))
}

async fn put(
    w: &World,
    name: &str,
    value: &[u8],
    rid: &str,
) -> Result<PutToolSecretResponse, Status> {
    put_frames(
        &w.deps,
        &[header(name, ToolSecretKind::Opaque, rid), chunk(value)],
    )
    .await
}

fn rid(n: u64) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

async fn list(w: &World) -> ListToolSecretsResponse {
    let req = ListToolSecretsRequest {
        project: "alpha".into(),
    };
    let mut got = w
        .call("/fort.v1.ToolService/ListToolSecrets", &req)
        .await
        .unwrap();
    got.remove(0)
}

async fn delete(w: &World, name: &str) -> Result<Vec<DeleteToolSecretResponse>, Status> {
    let req = DeleteToolSecretRequest {
        project: "alpha".into(),
        name: name.into(),
    };
    w.call("/fort.v1.ToolService/DeleteToolSecret", &req).await
}

/// Every 16-byte window of each value is absent from `seen`.
fn no_window(seen: &str, values: &[&[u8]]) {
    for v in values {
        for w in v.windows(16) {
            let w = std::str::from_utf8(w).unwrap();
            assert!(!seen.contains(w), "a value leaked: {w}");
        }
    }
}

fn status_text(s: &Status) -> String {
    format!("{} {:?}", s.message(), detail_of(s))
}

// contract: API-002 (no answer, error or ledgered record of the secret RPCs carries a value)
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "every answer and error of the three RPCs, one scan"
)]
async fn api_002_tool_secrets_never_returned() {
    let (w, _) = secrets(None).await;
    let registry = br#"{"server":"ghcr.io","username":"bot","password":"reg-password-0123456789"}"#;
    let mut seen = String::new();
    for (n, (name, v)) in [("db", VALUE), ("db", OTHER)].into_iter().enumerate() {
        let got = put(&w, name, v, &rid(u64::try_from(n).unwrap()))
            .await
            .unwrap();
        let _ = write!(seen, "{got:?}");
        assert_eq!(got.secret.unwrap().version, u32::try_from(n).unwrap() + 1);
    }
    let reg = [
        header("reg", ToolSecretKind::Registry, &rid(9)),
        chunk(registry),
    ];
    let _ = write!(seen, "{:?}", put_frames(&w.deps, &reg).await.unwrap());
    let _ = write!(seen, "{:?}", list(&w).await);
    let big = vec![b'x'; 64 * 1024];
    let errors = [
        put_frames(
            &w.deps,
            &[
                header("big", ToolSecretKind::Opaque, &rid(20)),
                chunk(&big),
                chunk(VALUE),
            ],
        )
        .await,
        put_frames(
            &w.deps,
            &[
                header("shape", ToolSecretKind::Registry, &rid(21)),
                chunk(VALUE),
            ],
        )
        .await,
        put_frames(
            &w.deps,
            &[
                header("two", ToolSecretKind::Opaque, &rid(22)),
                chunk(VALUE),
                header("two", ToolSecretKind::Opaque, &rid(22)),
            ],
        )
        .await,
        put(&w, "db", OTHER, &rid(0)).await,
    ];
    let codes: Vec<Code> = errors
        .iter()
        .map(|e| e.as_ref().unwrap_err().code())
        .collect();
    assert_eq!(
        codes,
        [
            Code::ResourceExhausted,
            Code::InvalidArgument,
            Code::InvalidArgument,
            Code::AlreadyExists
        ]
    );
    for e in &errors {
        seen.push_str(&status_text(e.as_ref().unwrap_err()));
    }
    delete(&w, "db").await.unwrap();
    let ledgered = w.store.pending(100).await.unwrap();
    let _ = write!(seen, "{ledgered:?}");
    no_window(&seen, &[VALUE, OTHER, b"reg-password-0123456789"]);
}

// contract: TLH-005 (the API response scan: answers carry metadata only, and the stored rows
// are sealed, so neither holds the plaintext)
#[tokio::test]
async fn tlh_005_api_response_scan() {
    let (w, _) = secrets(None).await;
    let got = put(&w, "db", VALUE, RID).await.unwrap().secret.unwrap();
    assert_eq!(
        (got.name.as_str(), got.version, got.kind),
        ("db", 1, ToolSecretKind::Opaque as i32)
    );
    let listed = list(&w).await;
    assert_eq!(listed.secrets, std::slice::from_ref(&got));
    let p = w.project("alpha").await;
    let stored = w
        .store
        .get_sealed(&p, &SecretName::new("db").unwrap())
        .await
        .unwrap()
        .unwrap();
    let blob = format!("{:?} {:?}", stored.sealed.ciphertext, stored.sealed.nonce);
    assert!(
        !stored
            .sealed
            .ciphertext
            .windows(VALUE.len())
            .any(|c| c == VALUE)
    );
    no_window(&format!("{got:?} {listed:?} {blob}"), &[VALUE]);
}

// The put stream: the header first and once, a value of 1 byte to 64 KiB, and the header's
// project the one the layer authorised.
#[tokio::test]
async fn tool_secret_put_stream_rules() {
    let (w, flaky) = secrets(None).await;
    let h = || header("db", ToolSecretKind::Opaque, RID);
    let cases = [
        (vec![chunk(VALUE), h()], Code::InvalidArgument),
        (vec![h()], Code::InvalidArgument),
        (
            vec![h(), chunk(&vec![b'x'; 64 * 1024 + 1])],
            Code::ResourceExhausted,
        ),
        (
            vec![header("db", ToolSecretKind::Unspecified, RID), chunk(VALUE)],
            Code::InvalidArgument,
        ),
        (
            vec![
                header("db", ToolSecretKind::Opaque, "not-a-uuid"),
                chunk(VALUE),
            ],
            Code::InvalidArgument,
        ),
    ];
    for (msgs, code) in cases {
        assert_eq!(put_frames(&w.deps, &msgs).await.unwrap_err().code(), code);
    }
    assert_eq!(
        flaky.puts.load(Ordering::SeqCst),
        0,
        "no refused stream reached the store"
    );
    // The layer resolves `alpha`; by the handler's own lookup the name is now `gamma`'s.
    let gamma = w.project("gamma").await;
    let mut deps = w.deps.clone();
    deps.scopes = Arc::new(Moved {
        inner: deps.scopes.clone(),
        calls: AtomicUsize::new(0),
        to: gamma,
    });
    let moved = put_frames(&deps, &[h(), chunk(VALUE)]).await.unwrap_err();
    assert_eq!(moved.code(), Code::PermissionDenied);
}

/// Answers `project` truthfully once (the layer), then with `to` (the handler).
struct Moved {
    inner: Arc<dyn ScopeLookup>,
    calls: AtomicUsize,
    to: ProjectId,
}

#[async_trait]
impl ScopeLookup for Moved {
    async fn project(&self, s: &str) -> Result<Option<ProjectId>, crate::ApiError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return self.inner.project(s).await;
        }
        Ok(Some(self.to))
    }
    async fn agent(&self, id: fort_core::AgentId) -> Result<Option<ProjectId>, crate::ApiError> {
        self.inner.agent(id).await
    }
    async fn tool_server(&self, id: ToolServerId) -> Result<Option<ProjectId>, crate::ApiError> {
        self.inner.tool_server(id).await
    }
    async fn approval(
        &self,
        id: fort_core::ApprovalId,
    ) -> Result<Option<ProjectId>, crate::ApiError> {
        self.inner.approval(id).await
    }
    async fn challenge(
        &self,
        id: fort_core::ChallengeId,
    ) -> Result<Option<ProjectId>, crate::ApiError> {
        self.inner.challenge(id).await
    }
    async fn binding(
        &self,
        id: fort_core::identity::BindingId,
    ) -> Result<Option<Scope>, crate::ApiError> {
        self.inner.binding(id).await
    }
    fn invalidate(&self) {
        self.inner.invalidate();
    }
}

#[path = "tool_secrets_more_tests.rs"]
mod more;

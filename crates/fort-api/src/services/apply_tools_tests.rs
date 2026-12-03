//! Decision F1 through `router()`: the tool-server spec hash an apply writes, a failed refresh
//! and its repair (a replay, a no-change apply, start-up's `rehash_tool_servers`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::atomic::Ordering;

use fort_core::policy_ir::{PolicyIr, ToolServerIr};
use fort_store::StoreError;
use fort_store::repos::ToolServerRepo;
use fort_store::types::{Desired, ToolServerRecord};
use tonic::Code;
use tower::ServiceExt as _;

use super::super::apply_desired::PLACEHOLDER_SPEC_VERSION;
use super::super::apply_tools::{TOOL_SPEC_VERSION, placeholder_hash, rehash_tool_servers, spec};
use super::super::policy::active;
use super::super::policy_tests::with_ops;
use super::super::project_tests::project_id;
use super::super::test_world::{Files, Method, World, projects, system_draft};

const NOW: fort_core::TimestampMs = fort_core::TimestampMs::from_millis(1_700_000_000_000);
use super::{APPLY, admin, apply, key, req, services};

/// Project `sre` with tool server `ops` (one governed CIDR, no credentials).
fn ops() -> Files {
    with_ops(projects(&["sre"]), "sre")
}

async fn server(w: &World) -> ToolServerRecord {
    let rows = ToolServerRepo::desired_all(&*w.store).await.unwrap();
    rows.into_iter()
        .find(|r| r.name.as_str() == "ops" && r.desired == Desired::Present)
        .unwrap()
}

async fn active_ir(w: &World) -> PolicyIr {
    active(&services(w)).await.unwrap().unwrap().2
}

fn decl(ir: &PolicyIr) -> &ToolServerIr {
    &ir.projects["sre"].tool_servers["ops"]
}

fn is_placeholder(row: &ToolServerRecord) -> bool {
    row.spec_version == PLACEHOLDER_SPEC_VERSION
        && row.spec_json == "{}"
        && row.spec_hash == placeholder_hash()
}

/// Applies `ops` with the first `refresh_spec_hashes` failing: committed, but a placeholder.
async fn failed_refresh(w: &World, id: &str) {
    w.faults.fail(Method::RefreshSpecHashes, 0, StoreError::Io);
    let st = apply(w, &ops(), id).await.unwrap_err();
    assert_eq!(st.code(), Code::Internal);
    assert!(is_placeholder(&server(w).await));
    assert!(!services(w).tools_fresh());
}

#[tokio::test]
async fn tool_server_hash_matches_toolhost() {
    let w = admin();
    apply(&w, &ops(), "").await.unwrap();
    let row = server(&w).await;
    let ir = active_ir(&w).await;
    let decl = decl(&ir);
    // The real ids, which `commit_apply` assigned, and no secret versions.
    let want = spec(row.id, row.project_id, decl);
    assert_eq!((want.id, want.project), (row.id, row.project_id));
    assert_eq!(row.spec_version, TOOL_SPEC_VERSION);
    assert_eq!(row.spec_hash, want.spec_hash(&[]));
    assert_ne!(row.spec_hash, placeholder_hash());
    let json: serde_json::Value = serde_json::from_str(&row.spec_json).unwrap();
    assert_eq!(json["name"], "ops");
    assert_eq!(json["port"], 8080);
    assert!(services(&w).tools_fresh());
}

#[tokio::test]
async fn refresh_failure_leaves_placeholder() {
    let w = admin();
    failed_refresh(&w, "").await;
    // The gate load and the trigger still ran; the placeholder keeps the executor away.
    assert_eq!(w.gate.loads.lock().unwrap().len(), 1);
    assert!(services(&w).policy_loaded());
    assert_eq!(w.trigger.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn refresh_failure_then_retry_repairs() {
    // A replay of the same request.
    let w = admin();
    let id = key();
    failed_refresh(&w, &id).await;
    let r = w
        .unary::<fort_proto::v1::ApplyBundleResponse>(APPLY, &req(&ops(), "", &id))
        .await
        .unwrap();
    assert!(!r.apply_id.is_empty() && !r.noop);
    assert_eq!(server(&w).await.spec_version, TOOL_SPEC_VERSION);
    assert!(services(&w).tools_fresh());
    // A no-change apply of the same bundle, without a restart.
    let w = admin();
    failed_refresh(&w, "").await;
    let r = apply(&w, &ops(), "").await.unwrap();
    assert!(r.noop);
    assert_eq!(server(&w).await.spec_version, TOOL_SPEC_VERSION);
    assert!(services(&w).tools_fresh());
}

#[tokio::test]
async fn rehash_repairs_placeholder_tool_hash() {
    let w = admin();
    failed_refresh(&w, "").await;
    let ir = active_ir(&w).await;
    let s = &*w.store;
    assert_eq!(rehash_tool_servers(s, s, s, &ir).await.unwrap(), 1);
    let row = server(&w).await;
    assert_eq!(row.spec_version, TOOL_SPEC_VERSION);
    let want = spec(row.id, row.project_id, decl(&ir)).spec_hash(&[]);
    assert_eq!(row.spec_hash, want);
    assert_eq!(
        rehash_tool_servers(s, s, s, &ir).await.unwrap(),
        0,
        "nothing left"
    );
}

/// Writes version `n` of secret `tok` in project `sre`, as `PutToolSecret` does.
async fn put_tok(w: &World, n: u8) -> u32 {
    use fort_store::repos::ToolSecretRepo;
    let p = project_id(&w.store, "sre").await;
    let blob = fort_store::types::SealedBlob {
        nonce: vec![n; 12],
        ciphertext: vec![n; 32],
        kek_id: "kek1".to_owned(),
    };
    let (by, kind) = (
        fort_core::ActorRef::system(),
        fort_core::toolhost::SecretKind::Opaque,
    );
    let name = "tok".parse().unwrap();
    w.store
        .put_sealed(
            &p,
            &name,
            kind,
            &blob,
            u32::from(n),
            &by,
            system_draft(NOW),
            None,
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn secret_rotation_refreshes_spec_hash() {
    // SPA-377 (#143 merged first): a new version of a credential the server uses changes
    // toolhost's hash; `PutToolSecret` refreshes the stored one, once, and triggers the
    // reconciler, so the planner sees the server as current instead of re-ensuring it.
    let w = admin();
    apply(&w, &ops(), "").await.unwrap();
    assert_eq!(put_tok(&w, 1).await, 1);
    let mut with_cred = ops();
    let path = "projects/sre/tool-servers/ops.yaml";
    let yaml = with_cred.get_mut(path).unwrap();
    yaml.push_str("credentials:\n  - { secret: tok, env: TOKEN }\n");
    apply(&w, &with_cred, "").await.unwrap();
    let v1 = server(&w).await.spec_hash;
    assert_eq!(put_tok(&w, 2).await, 2);
    let calls = w.trigger.calls.load(Ordering::SeqCst);
    super::super::apply_tools::refresh_after_rotation(&services(&w))
        .await
        .unwrap();
    let row = server(&w).await;
    let ir = active_ir(&w).await;
    let want = spec(row.id, row.project_id, decl(&ir)).spec_hash(&[("tok".parse().unwrap(), 2)]);
    assert_ne!(row.spec_hash, v1);
    assert_eq!(row.spec_hash, want, "toolhost's hash with version 2");
    assert_eq!(w.trigger.calls.load(Ordering::SeqCst), calls + 1);
    let s = &*w.store;
    assert_eq!(
        rehash_tool_servers(s, s, s, &ir).await.unwrap(),
        0,
        "one change, then current"
    );
}

// contract: API-006
#[tokio::test]
async fn recovery_aborts_a_row_whose_secret_was_deleted() {
    // Gate 3 round 7: a staged apply adding credential `tok`, which is then deleted (the active
    // bundle never used it), cannot be rebuilt; recovery aborts it instead of failing every
    // start-up at that row.
    use fort_store::repos::{BundleRepo, ToolSecretRepo};
    let w = admin();
    apply(&w, &ops(), "").await.unwrap();
    put_tok(&w, 1).await;
    let mut with_cred = ops();
    let yaml = with_cred
        .get_mut("projects/sre/tool-servers/ops.yaml")
        .unwrap();
    yaml.push_str("credentials:\n  - { secret: tok, env: TOKEN }\n");
    let id = key();
    super::left_staged(&w, &with_cred, &id).await;
    let before = BundleRepo::active(&*w.store, &fort_core::OrgId::default())
        .await
        .unwrap();
    let p = project_id(&w.store, "sre").await;
    let rec = system_draft(NOW);
    let name = "tok".parse().unwrap();
    w.store
        .delete(&p, &name, &fort_core::ActorRef::system(), rec)
        .await
        .unwrap();
    let after = super::super::test_world::world_with(w.store.clone());
    let handle = after.deps.services_handle().unwrap();
    assert_eq!(
        super::super::apply::recover_staged(&handle).await.unwrap(),
        1
    );
    let row = super::row(&after, &id).await.unwrap();
    assert_eq!(
        (row.state, row.abort_reason.as_str()),
        (fort_store::types::ApplyState::Aborted, "recovery")
    );
    let now = BundleRepo::active(&*w.store, &fort_core::OrgId::default())
        .await
        .unwrap();
    assert_eq!(now.map(|a| a.bundle_hash), before.map(|a| a.bundle_hash));
}

#[tokio::test]
async fn stale_refresh_never_marks_a_later_write_fresh() {
    // Gate 3 round 8: a refresh that started before a secret write (and so read the old
    // version) cannot mark the stored hashes fresh once the write has invalidated them.
    let w = admin();
    let s = services(&w);
    let g = s.tools_generation();
    s.invalidate_tools();
    s.mark_tools_fresh_at(g);
    assert!(!s.tools_fresh(), "the write's generation is still stale");
    s.mark_tools_fresh_at(s.tools_generation());
    assert!(s.tools_fresh());
}

#[tokio::test]
async fn rotation_refresh_runs_after_the_drain_starts() {
    // Gate 3 round 10: the refresh runs on the secret write's own admitted task, so a drain
    // that starts between the write's commit and the refresh does not leave stale hashes.
    let w = admin();
    apply(&w, &ops(), "").await.unwrap();
    let mut with_cred = ops();
    let path = "projects/sre/tool-servers/ops.yaml";
    let yaml = with_cred.get_mut(path).unwrap();
    yaml.push_str("credentials:\n  - { secret: tok, env: TOKEN }\n");
    assert_eq!(put_tok(&w, 1).await, 1);
    apply(&w, &with_cred, "").await.unwrap();
    let v1 = server(&w).await.spec_hash;
    assert_eq!(put_tok(&w, 2).await, 2);
    assert_eq!(
        w.deps.drain.drain(std::time::Duration::from_secs(1)).await,
        0
    );
    super::super::apply_tools::refresh_after_rotation(&services(&w))
        .await
        .unwrap();
    assert_ne!(
        server(&w).await.spec_hash,
        v1,
        "the refresh was refused by the drain"
    );
}

// The `PutToolSecret` RPC itself, through `router()` (SPA-377's refresh is already in
// `ToolServiceApi::put_tool_secret`): regression tests for design/10 §3.4's rolling replace on a
// secret change. `// rule: design/10 §3.4 rolling replace`

use std::sync::Arc;

use fort_core::OrgId;
use fort_core::SystemClock;
use fort_core::policy_ir::PolicyIr as Ir;
use fort_proto::v1::{
    PutToolSecretRequest, PutToolSecretResponse, ToolSecretHeader, ToolSecretKind,
    put_tool_secret_request,
};
use fort_toolhost::relay::ActiveIr;
use fort_toolhost::{FileKek, SealedSecrets};

use super::super::test_world::messages;
use super::super::tool_secrets::{SecretLedger, ToolSecretApi};
use crate::authz::layer_tests::{frame, raw};

struct NoIr;

impl ActiveIr for NoIr {
    fn active_ir(&self) -> Option<Arc<Ir>> {
        None
    }
}

/// `sre`'s tool server `ops` using credential `tok` (version 1), with the secret RPCs wired over
/// the world's store. Caller 1 holds every permission.
async fn rotating() -> World {
    let mut w = admin();
    apply(&w, &ops(), "").await.unwrap();
    assert_eq!(put_tok(&w, 1).await, 1);
    let mut with_cred = ops();
    let yaml = with_cred
        .get_mut("projects/sre/tool-servers/ops.yaml")
        .unwrap();
    yaml.push_str("credentials:\n  - { secret: tok, env: TOKEN }\n");
    apply(&w, &with_cred, "").await.unwrap();
    let kek = Arc::new(FileKek::from_test_bytes(&[7; 32]));
    let ledger = Arc::new(SecretLedger::new(Arc::new(SystemClock)));
    let sealed = SealedSecrets::new(w.store.clone(), kek, ledger);
    w.deps.tool_secrets = Some(ToolSecretApi::new(
        Arc::new(sealed),
        Arc::new(NoIr),
        w.store.clone(),
        w.store.clone(),
        Arc::new(SystemClock),
        OrgId::default(),
    ));
    w
}

/// `PutToolSecret` of `tok` in `sre` with `rid`, as caller 1.
async fn put_rpc(
    w: &World,
    value: &[u8],
    rid: &str,
) -> Result<PutToolSecretResponse, tonic::Status> {
    let header = PutToolSecretRequest {
        part: Some(put_tool_secret_request::Part::Header(ToolSecretHeader {
            project: "sre".into(),
            name: "tok".into(),
            kind: ToolSecretKind::Opaque.into(),
            request_id: rid.into(),
        })),
    };
    let chunk = PutToolSecretRequest {
        part: Some(put_tool_secret_request::Part::Chunk(value.to_vec().into())),
    };
    let frames: Vec<u8> = [header, chunk].iter().flat_map(frame).collect();
    let path = "/fort.v1.ToolService/PutToolSecret";
    let resp = crate::router(&w.deps)
        .oneshot(raw(path, frames, Some("Bearer 1")))
        .await
        .unwrap();
    messages::<PutToolSecretResponse>(resp)
        .await
        .map(|mut m| m.remove(0))
}

/// The hash toolhost reports for `ops` with `tok` at version `v`.
async fn hash_with(w: &World, v: u32) -> fort_core::toolhost::SpecHash {
    let (row, ir) = (server(w).await, active_ir(w).await);
    spec(row.id, row.project_id, decl(&ir)).spec_hash(&[("tok".parse().unwrap(), v)])
}

// rule: design/10 §3.4 rolling replace
#[tokio::test]
async fn secret_write_changes_the_desired_hash() {
    // A successful write of a credential a tool server uses changes its stored hash to the one
    // toolhost reports for the new version, and kicks the reconciler once.
    let w = rotating().await;
    let v1 = server(&w).await.spec_hash;
    let calls = w.trigger.calls.load(Ordering::SeqCst);
    let done = put_rpc(&w, b"value-two", &key()).await.unwrap();
    assert_eq!(done.secret.unwrap().version, 2);
    let row = server(&w).await;
    assert_ne!(row.spec_hash, v1, "the stored hash moved");
    assert_eq!(
        row.spec_hash,
        hash_with(&w, 2).await,
        "toolhost's hash with version 2"
    );
    assert_eq!(w.trigger.calls.load(Ordering::SeqCst), calls + 1);
    assert!(
        services(&w).tools_fresh(),
        "marked fresh after a good refresh"
    );
}

// rule: design/10 §3.4 rolling replace
#[tokio::test]
async fn secret_write_refresh_failure_returns_an_error() {
    // The refresh after the write fails: the RPC answers an error, never success. The secret
    // stays written, the stored hash stays stale, and the daemon is not marked fresh.
    let w = rotating().await;
    let v1 = server(&w).await.spec_hash;
    w.faults.fail(Method::RefreshSpecHashes, 0, StoreError::Io);
    let err = put_rpc(&w, b"value-two", &key()).await.unwrap_err();
    assert_eq!(err.code(), Code::Internal, "{err:?}");
    assert_eq!(
        server(&w).await.spec_hash,
        v1,
        "the stored hash is still the old one"
    );
    assert!(!services(&w).tools_fresh());
}

// rule: design/10 §3.4 rolling replace
#[tokio::test]
async fn secret_write_replay_after_failed_refresh_refreshes() {
    // The retry of the same `request_id` answers the first write's result and runs the refresh
    // again, so the stored hash catches up: the caller who saw an error and retried is repaired.
    let w = rotating().await;
    let rid = key();
    w.faults.fail(Method::RefreshSpecHashes, 0, StoreError::Io);
    put_rpc(&w, b"value-two", &rid).await.unwrap_err();
    let stale = server(&w).await.spec_hash;
    let done = put_rpc(&w, b"value-two", &rid).await.unwrap();
    assert_eq!(
        done.secret.unwrap().version,
        2,
        "the first write's result, not version 3"
    );
    let row = server(&w).await;
    assert_ne!(row.spec_hash, stale);
    assert_eq!(row.spec_hash, hash_with(&w, 2).await);
    assert!(services(&w).tools_fresh());
}

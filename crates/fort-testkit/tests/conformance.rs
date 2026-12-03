//! Every `fort-store` conformance suite against `FakeStore` (engineering-standards §2: every
//! repository has a fake that passes the same suite as the SQLite implementation). One test per
//! suite, named `conformance_<repo>_fake`; each case runs on a fresh store.

use fort_store::conformance::{
    Outcome, agents, api_requests, apply_step_up, approvals, bundles, checkpoint_heads, identity,
    identity_bindings, identity_roles, identity_tokens, labels, ledger, meta, outbox, probe,
    projects, providers, runtime_ops, runtime_stop, sandboxes, stops, tool_secrets, tool_servers,
};
use fort_testkit::FakeStore;

/// Changes one stored column of an apply step-up row.
type Tamper = fn(&mut fort_store::types::ApplyStepUp);

fn passed(o: Outcome) {
    let failure = o.err().map(|f| f.to_string());
    assert_eq!(failure, None);
}

#[tokio::test]
async fn conformance_meta_fake() {
    passed(meta::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_ledger_outbox_fake() {
    // contract: LED-017
    passed(outbox::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_projects_fake() {
    passed(projects::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_project_create_fake() {
    // contract: LED-017, API-007
    passed(projects::run_create(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_labels_fake() {
    passed(labels::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_bundles_fake() {
    // contract: POL-001
    passed(bundles::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_agents_fake() {
    // contract: RTM-004
    passed(agents::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_api_requests_fake() {
    // contract: API-007
    passed(api_requests::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_probe_fake() {
    // contract: TRU-003
    passed(probe::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_sandboxes_fake() {
    // contract: RTM-008
    passed(sandboxes::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_runtime_ops_fake() {
    // contract: RTM-002, RTM-006
    passed(runtime_ops::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_runtime_stop_fake() {
    // contract: RTM-011
    passed(runtime_stop::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_tool_secrets_fake() {
    passed(tool_secrets::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_tool_servers_fake() {
    // contract: ARC-010, RTM-004
    passed(tool_servers::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_providers_fake() {
    passed(providers::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_identity_fake() {
    passed(identity::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_token_fake() {
    passed(identity_tokens::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_role_fake() {
    // contract: RBAC-001, RBAC-011
    passed(identity_roles::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_binding_fake() {
    // contract: RBAC-007, RBAC-010
    passed(identity_bindings::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_approvals_fake() {
    // contract: ENF-008, APR-006
    passed(approvals::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_stops_fake() {
    // contract: STP-002, STP-003
    passed(stops::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_ledger_fake() {
    // contract: LED-001, LED-010, LED-017
    passed(ledger::run(async || FakeStore::new()).await);
}

/// The fakes link no database driver: `fort-testkit` names neither `sqlx` nor an SQLite crate
/// (`cargo xtask check-deps` enforces the same rule on the whole graph).
#[test]
fn arc_009_fakes_depend_on_no_sqlx() {
    // contract: ARC-009
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let manifest = std::fs::read_to_string(path).unwrap();
    for driver in ["sqlx", "rusqlite", "libsqlite3-sys", "sqlite"] {
        let declared = manifest
            .lines()
            .map(str::trim_start)
            .any(|l| l.starts_with(&format!("{driver} ")) || l.starts_with(&format!("{driver}.")));
        assert!(!declared, "fort-testkit declares {driver}");
    }
}

#[tokio::test]
async fn conformance_checkpoint_heads_fake() {
    // contract: SEC-007, ARC-012
    passed(checkpoint_heads::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_local_accounts_fake() {
    // contract: AUTH-015, AUTH-016, RBAC-010
    passed(
        Box::pin(fort_store::conformance::local_accounts::run(async || {
            FakeStore::new()
        }))
        .await,
    );
}

#[tokio::test]
async fn apr_003_fake_legacy_vote_voided() {
    // contract: APR-003
    passed(
        fort_store::conformance::local_accounts::legacy_vote_voided(
            &FakeStore::new(),
            async |s: &FakeStore, p| s.forget_local_person(p),
        )
        .await,
    );
}

#[tokio::test]
async fn auth_015_fake_concurrent_exchange() {
    // contract: AUTH-015
    fort_store::conformance::local_accounts::race_exchange(std::sync::Arc::new(FakeStore::new()))
        .await
        .unwrap();
}

#[tokio::test]
async fn auth_017_concurrent_reset_decide() {
    // contract: AUTH-017, APR-006
    fort_store::conformance::local_accounts::race_reset_decide(std::sync::Arc::new(
        FakeStore::new(),
    ))
    .await
    .unwrap();
}

#[tokio::test]
async fn rbac_007_fake_concurrent_bootstrap() {
    // contract: RBAC-007
    fort_store::conformance::local_accounts::race_bootstrap(std::sync::Arc::new(FakeStore::new()))
        .await
        .unwrap();
}

#[tokio::test]
async fn conformance_apply_step_up_fake() {
    // contract: AUTH-019
    passed(apply_step_up::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_apply_step_up_local_fake() {
    // contract: AUTH-019
    passed(apply_step_up::local::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn conformance_bundle_stage_with_proof_fake() {
    // contract: API-006
    passed(fort_store::conformance::apply_step_up_stage::run(async || FakeStore::new()).await);
}

#[tokio::test]
async fn auth_019_apply_binding_swap_matrix_fake() {
    // contract: AUTH-019
    passed(apply_step_up::swap_matrix(&FakeStore::new()).await);
}

#[tokio::test]
async fn auth_019_apply_proof_single_use_fake() {
    // contract: AUTH-019
    passed(apply_step_up::single_use(&FakeStore::new()).await);
}

/// The fake's tamper hook changes a stored row in place, as raw SQL does on SQLite: the row is
/// then neither found nor spent, and fails its binding check.
#[tokio::test]
async fn auth_019_tampered_snapshot_is_binding_mismatch_fake() {
    // contract: AUTH-019
    use fort_core::ActorRef;
    use fort_core::runtime::ApplyId;
    use fort_core::stepup::ApplyPurpose;
    use fort_store::StoreError;
    use fort_store::conformance::apply_step_up::{TTL, key, principal, proof, row};
    use fort_store::repos::ApplyStepUpRepo;
    use fort_store::types::TimestampMs;

    let t0 = 1_700_000_000_000;
    let at = TimestampMs::from_millis;
    let tampers: Vec<(&str, Tamper)> = vec![
        ("summary", |r| r.summary_json.push(' ')),
        ("digest column", |r| r.widening_digest = [0; 32]),
        ("bundle", |r| {
            r.bundle_hash = fort_core::BundleHash::from_bytes([0; 32]);
        }),
        ("base", |r| r.base_hash = None),
        ("purpose", |r| r.purpose = ApplyPurpose::Preapprove),
    ];
    for (n, (what, tamper)) in (1u128..).zip(tampers) {
        let s = FakeStore::new();
        let p = principal(&s, 0, "tamper").await.unwrap();
        let who = ActorRef::principal(p);
        let r = row(n, p, ApplyPurpose::Apply, &who, t0 + 60_000, "tamper").unwrap();
        s.create(&r, 3).await.unwrap();
        s.complete(r.id, &proof(&r, "tamper").unwrap(), TTL, at(t0 + 5_000))
            .await
            .unwrap();
        assert!(s.tamper_apply_step_up(r.id, tamper), "{what}");
        let read = s.get(r.id).await.unwrap().unwrap();
        assert_eq!(
            read.verify_binding(),
            Err(StoreError::Constraint("binding_mismatch")),
            "{what}"
        );
        let k = key(&r);
        assert_eq!(
            s.find_valid(&k, at(t0 + 6_000)).await.unwrap(),
            None,
            "{what}"
        );
        let by = ApplyId::from_ulid(ulid::Ulid::from_parts(1, 9));
        assert!(
            s.consume(r.id, &k, by, at(t0 + 6_000)).await.is_err(),
            "{what}"
        );
    }
}

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::needless_pass_by_value
)]

use std::collections::BTreeMap;

use fort_core::ledger::payload::{EntryBody, RuntimeWrite, SandboxDeleteOutcome};
use fort_core::ledger::{Actor, LedgerError, LedgerRecord, StreamRef};
use fort_core::policy_ir::{AgentName, ProjectName};
use fort_core::runtime::{
    IntentHashes, OpId, SandboxName, SandboxObservation, SandboxPhase, SandboxRef, WorkspaceRef,
};
use fort_core::{
    AgentId, AgentRef, BundleHash, Generation, OrgId, ProjectId, SandboxId, StopId, TimestampMs,
};
use fort_store::types::{AgentRecord, AgentStatus, Desired, SandboxRecord};
use ulid::Ulid;

use super::ledger_events::{self, Common, Facts};
use crate::model::{DesiredAgent, ObservedAgent};
use crate::plan::{AgentPlan, Next};

fn hashes(s: u8, n: u8) -> IntentHashes {
    IntentHashes {
        static_hash: [s; 32],
        network_hash: [n; 32],
        intent_hash: [s ^ n; 32],
    }
}

fn record() -> AgentRecord {
    let image = format!("registry.example/fort/agent@sha256:{}", "ab".repeat(32));
    AgentRecord {
        agent: AgentRef {
            id: AgentId::from_ulid(Ulid::from_parts(1, 1)),
            project_id: ProjectId::from_ulid(Ulid::from_parts(2, 1)),
            project_name: ProjectName::new("proj").unwrap(),
            name: AgentName::new("worker").unwrap(),
        },
        org_id: OrgId::default(),
        image: image.parse().unwrap(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        hashes: hashes(2, 1),
        bundle_hash: BundleHash::from_bytes([1; 32]),
        policy_apply_id: None,
        widening_apply_id: None,
        generation: Generation::new(1).ok(),
        desired: Desired::Present,
        status: AgentStatus::Running,
        status_reason: String::new(),
        stopped: false,
        restart_request: None,
        last_restart_count: 0,
        stable_restart_count: None,
        stable_since: None,
        failure_count: 0,
        failure_window_start: None,
        next_attempt_at: None,
        created_at: TimestampMs::from_millis(1),
        updated_at: TimestampMs::from_millis(1),
        deleted_at: None,
    }
}

fn sandbox(r: &AgentRecord) -> SandboxRecord {
    SandboxRecord {
        sandbox_id: SandboxId::new("sbx-1").unwrap(),
        org_id: OrgId::default(),
        agent_id: r.agent.id,
        generation: Generation::FIRST,
        name: SandboxName::new("a1").unwrap(),
        workspace: WorkspaceRef::new("proj").unwrap(),
        policy_version: 1,
        policy_hash: "old-policy".to_owned(),
        bundle_hash: r.bundle_hash,
        hashes: hashes(1, 1),
        last_op_id: OpId::from_random([7; 16]),
        adopted: false,
        created_at: TimestampMs::from_millis(1),
        ended_at: None,
    }
}

fn observed(r: &AgentRecord) -> ObservedAgent {
    let rt = SandboxObservation {
        sandbox: SandboxRef {
            workspace: WorkspaceRef::new("proj").unwrap(),
            name: SandboxName::new("a1").unwrap(),
            id: Some(SandboxId::new("sbx-1").unwrap()),
        },
        phase: SandboxPhase::Ready,
        labels: BTreeMap::new(),
        annotations: BTreeMap::new(),
        image: format!("registry.example/worker@sha256:{}", "cd".repeat(32)),
        providers: vec![],
        current_policy_version: 1,
        restart_count: 12,
        exit_code: Some(3),
        conditions: vec![],
        resource_version: 4,
    };
    ObservedAgent {
        sandbox: Some(sandbox(r)),
        runtime: Some(rt),
        ..ObservedAgent::default()
    }
}

/// `body` as the ledger would record it on `stream`.
fn entry(stream: StreamRef, body: EntryBody) -> Result<LedgerRecord, LedgerError> {
    let ts = TimestampMs::from_millis(5);
    LedgerRecord::new(stream, ts, Actor::System {}, None, body, None)
}

fn check(stream: StreamRef, body: EntryBody) -> serde_json::Value {
    let rec = entry(stream, body.clone()).unwrap_or_else(|e| panic!("{body:?}: {e}"));
    serde_json::to_value(rec.body()).unwrap()
}

/// Every payload field present: no `null`, no missing optional field.
fn full(v: &serde_json::Value, fields: &[&str]) {
    let payload = v.get("payload").unwrap();
    for f in fields {
        assert!(payload.get(*f).is_some(), "{f} missing in {v}");
    }
    for f in ["generation", "bundle_hash", "intent_hash"] {
        assert!(payload.get(f).is_some(), "{f} missing in {v}");
    }
}

#[test]
fn rtm_011_every_field_table_kind_is_built_with_all_its_fields() {
    // contract: RTM-011
    let r = record();
    let d = DesiredAgent::new(r.clone(), None, |_| None);
    let o = observed(&r);
    let plan = AgentPlan {
        next: Some(Next {
            status: AgentStatus::Pending,
            reason: "sandbox_lost",
            failure_count: 2,
            failure_window_start: None,
            next_attempt_at: None,
            restart_consumed: false,
            last_restart_count: 0,
            stable_restart_count: None,
            stable_since: None,
        }),
        actions: vec![],
    };
    let c = Common::of(&r);
    let f = Facts {
        d: &d,
        o: &o,
        plan: &plan,
        crash_loop_limit: 10,
        common: c,
    };
    let (op, sbx, stream) = (
        OpId::from_random([9; 16]),
        sandbox(&r),
        StreamRef::Agent(r.agent.id),
    );
    let stop_id = StopId::from_ulid(Ulid::from_parts(3, 1));
    let requested: [(&str, &[&str]); 8] = [
        (
            "policy_update_requested",
            &["op_id", "sandbox_id", "from_policy_hash"],
        ),
        ("redeploy_requested", &["op_id", "sandbox_id", "cause"]),
        ("agent_removal_requested", &["op_id", "sandbox_id"]),
        (
            "agent_crash_loop",
            &["op_id", "sandbox_id", "restart_count", "limit"],
        ),
        ("agent_stop_requested", &["op_id", "sandbox_id", "stop_id"]),
        ("agent_start_requested", &["op_id", "sandbox_id"]),
        (
            "stop_violation_corrected",
            &["op_id", "sandbox_id", "observed_phase"],
        ),
        ("runtime_ungoverned_stop", &["op_id", "sandbox_id", "cause"]),
    ];
    let built = |kind, stop| {
        let body = ledger_events::requested(kind, &f, op, &sbx, stop).unwrap();
        check(stream, body.unwrap())
    };
    for (kind, fields) in requested {
        let v = built(kind, Some(stop_id));
        assert_eq!(v["kind"], kind);
        full(&v, fields);
    }
    let v = built("redeploy_requested", None);
    assert_eq!(
        v["payload"]["cause"], "static_changed",
        "the snapshot's static hash differs"
    );
    let v = built("agent_crash_loop", None);
    assert_eq!(
        (
            v["payload"]["restart_count"].as_u64(),
            v["payload"]["limit"].as_u64()
        ),
        (Some(12), Some(10))
    );
    let v = built("policy_update_requested", None);
    assert_eq!(
        v["payload"]["from_policy_hash"], "old-policy",
        "from the sandbox row"
    );
    assert!(
        ledger_events::requested("agent_stop_requested", &f, op, &sbx, None)
            .unwrap()
            .is_none(),
        "no stop id: the caller writes runtime_write_requested"
    );
    let v = check(stream, ledger_events::plain("sandbox_lost", &f).unwrap());
    full(&v, &["sandbox_id", "phase", "failure_count"]);
    assert_eq!(
        v["payload"]["failure_count"].as_u64(),
        Some(2),
        "the counted failure"
    );
    let has_all = |body, fields: &[&str]| full(&check(stream, body), fields);
    for (kind, fields) in [
        ("agent_completed", &["sandbox_id", "exit_code"][..]),
        (
            "agent_restarted",
            &["sandbox_id", "restart_count", "exit_code"][..],
        ),
        ("agent_deleted", &[][..]),
    ] {
        has_all(ledger_events::plain(kind, &f).unwrap(), fields);
    }
    let v = check(
        stream,
        ledger_events::deploy_requested(c, op, "a1", &r).unwrap(),
    );
    full(&v, &["op_id", "sandbox_name", "image_digest"]);
    assert_eq!(
        v["payload"]["image_digest"],
        format!("sha256:{}", "ab".repeat(32))
    );
    let v = check(
        stream,
        ledger_events::deployed(
            c,
            &sbx,
            ledger_events::observed_digest(f.o).unwrap(),
            2,
            "p2",
        )
        .unwrap(),
    );
    full(
        &v,
        &[
            "op_id",
            "sandbox_id",
            "sandbox_name",
            "image_digest",
            "policy_version",
            "policy_hash",
        ],
    );
    assert_eq!(
        v["payload"]["op_id"],
        sbx.last_op_id.to_string(),
        "the linked row's create op"
    );
    let sid = sbx.sandbox_id.clone();
    has_all(
        ledger_events::policy_updated(c, op, sid.clone(), 2, "p2").unwrap(),
        &["op_id", "sandbox_id", "policy_version", "policy_hash"],
    );
    has_all(
        ledger_events::policy_update_failed(c, op, sid.clone(), 3, "x"),
        &["op_id", "sandbox_id", "attempt", "error_code"],
    );
    has_all(
        ledger_events::agent_stopped(c, op, sid.clone()),
        &["op_id", "sandbox_id"],
    );
    has_all(
        ledger_events::sandbox_deleted(c, op, sid, SandboxDeleteOutcome::Completed),
        &["op_id", "sandbox_id", "outcome"],
    );
    has_all(
        ledger_events::deploy_failed(c, op, "removed_before_ready"),
        &["op_id", "error_code"],
    );
    has_all(
        ledger_events::plain("sandbox_restart_after_gateway", &f).unwrap(),
        &["sandbox_id", "cause"],
    );
    let err = ledger_events::plain("not_a_reconciler_kind", &f).unwrap_err();
    assert!(
        matches!(err, crate::ReconcileError::Ledger(_)),
        "an unknown kind is an error, never skipped"
    );
}

#[test]
fn rtm_011_runtime_write_requested_on_both_streams() {
    // contract: RTM-011
    let r = record();
    let op = OpId::from_random([9; 16]);
    let agent = ledger_events::write_requested(
        Some(Common::of(&r)),
        op,
        RuntimeWrite::Delete,
        "a1",
        "resume",
    );
    full(
        &check(StreamRef::Agent(r.agent.id), agent.clone()),
        &["op_id", "write", "target", "cause"],
    );
    let system = ledger_events::write_requested(
        None,
        op,
        RuntimeWrite::EnsureProject,
        "proj",
        "project_present",
    );
    check(StreamRef::System, system);
    assert!(
        entry(StreamRef::System, agent).is_err(),
        "AgentCommon only on an agent stream"
    );
}

/// `deployed` reports the image the observed sandbox runs, not the agent's latest desired one:
/// an apply during the create (desired image `ab…`) leaves sandbox A's entry with A's `cd…`.
/// A sandbox with no pinned digest fails the entry (fail closed).
#[test]
fn deployed_reports_the_sandboxs_own_image() {
    let r = record();
    let mut o = observed(&r);
    assert_eq!(
        ledger_events::observed_digest(&o).unwrap(),
        format!("sha256:{}", "cd".repeat(32))
    );
    if let Some(rt) = o.runtime.as_mut() {
        rt.image = "registry.example/worker:latest".to_owned();
    }
    assert!(ledger_events::observed_digest(&o).is_err());
    o.runtime = None;
    assert!(ledger_events::observed_digest(&o).is_err());
}

/// The optional persisted `stop_id` lookup never holds a Stop back: a read that hangs past the
/// budget gives `None` (STP-006), and so does a failed one.
#[tokio::test(start_paused = true)]
async fn stop_id_lookup_is_bounded() {
    let hung = std::future::pending::<Result<u8, ()>>();
    let t0 = tokio::time::Instant::now();
    assert_eq!(ledger_events::within_stop_id_budget(hung).await, None);
    assert!(t0.elapsed() <= std::time::Duration::from_secs(1));
    assert_eq!(
        ledger_events::within_stop_id_budget(async { Err::<u8, ()>(()) }).await,
        None
    );
    assert_eq!(
        ledger_events::within_stop_id_budget(async { Ok::<u8, ()>(7) }).await,
        Some(7)
    );
}

/// `sandbox_restart_after_gateway` names the cause of the row that chose it: a gateway restart
/// (row 17a) stays one even after an earlier extension-auth outage has ended.
#[test]
fn restart_cause_is_the_rows_own() {
    use fort_core::ledger::payload::RestartAfterGatewayCause as C;
    let r = record();
    let d = DesiredAgent::new(r.clone(), None, |_| None);
    let mut o = observed(&r);
    // An earlier outage of the extension auth has ended.
    o.extension_auth.exit = Some(crate::model::AuthExit {
        confirmed: true,
        at: fort_core::TimestampMs::from_millis(1),
    });
    let cause = |row: &str| {
        let plan = AgentPlan {
            next: None,
            actions: vec![crate::plan::Action::Ledger {
                kind: "sandbox_restart_after_gateway",
                detail: BTreeMap::from([("cause", row.to_owned())]),
            }],
        };
        let f = Facts {
            d: &d,
            o: &o,
            plan: &plan,
            crash_loop_limit: 10,
            common: Common::of(&r),
        };
        match ledger_events::plain("sandbox_restart_after_gateway", &f).unwrap() {
            EntryBody::SandboxRestartAfterGateway(b) => b.cause,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(cause("gateway_restart"), C::GatewayRestart, "row 17a");
    assert_eq!(
        cause("gateway_extension_auth"),
        C::GatewayExtensionAuth,
        "row 17b"
    );
}

#[test]
fn rtm_010_a_lowercase_apply_id_annotation_is_the_same_apply() {
    // contract: RTM-010
    use crate::support::{for_intent, hashes, policy, record};
    let id: fort_core::runtime::ApplyId = "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C".parse().unwrap();
    let mut r = record(fort_store::types::AgentStatus::Running, 1, hashes(1, 1));
    r.policy_apply_id = Some(id);
    let mut p = for_intent(
        policy(fort_core::runtime::PolicyLoadStatus::Loaded),
        hashes(1, 1),
    );
    // The apply as a typed id, never its text: either case is the same apply.
    let lower = id.to_string().to_lowercase();
    p.provenance.insert("fort.io/apply-id".to_owned(), lower);
    assert!(super::settle_observe::provenance_matches(&p, &r));
    let other = "01JB2K6Y8Q9V3W4X5Y6Z7A8B9D".to_owned();
    p.provenance.insert("fort.io/apply-id".to_owned(), other);
    assert!(!super::settle_observe::provenance_matches(&p, &r));
}

//! `doctor --probe` tool servers over fakes (FU on #194; design/06 §3.5.1, design/16 §3.2,
//! R101): a probe spec deploys with its run's labels and the probe bundle, and
//! `remove_probe` removes exactly that run's containers after a restart, failing closed. No
//! registered contract ID covers these; each test names the guarantee in a plain comment.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::collections::HashMap;

use bollard::models::ContainerCreateBody;
use fort_core::ledger::payload::{EntryBody, ToolServerDeployed, ToolServerStopped, ToolStopCause};
use fort_core::policy_ir::{CompilerVersion, IrHash};
use fort_core::runtime::ApplyId;
use fort_core::{ActorRef, BundleHash, EngineId, OrgId, TimestampMs};
use fort_store::repos::{ProbeRepo, ToolServerRepo};
use fort_store::types::{Page, ProbeRows, StoredBundle, ToolServerQuery};
use fort_testkit::docker::DockerOp::{ListContainers, RemoveContainer};
use fort_toolhost::container::{Docker, DockerError};
use fort_toolhost::{ProbeRun, ToolHost, ToolHostError};
use support::host::{BUNDLE, Harness, T0, desired, healthy, set_spec};

const PROBE_BUNDLE: BundleHash = BundleHash::from_bytes([5; 32]);

fn run_id(n: u64) -> ApplyId {
    ApplyId::from_ulid(ulid::Ulid::from_parts(n, u128::from(n)))
}

/// The harness with its spec turned into run `n`'s probe tool server (rows as
/// `ProbeRepo::create_rows` writes them, the probe bundle stored, never made active).
async fn probe_harness(n: u64) -> (Harness, ProbeRun) {
    let mut h = Harness::new().await;
    let now = TimestampMs::from_millis(T0);
    let bundle = StoredBundle {
        hash: PROBE_BUNDLE,
        ir_hash: IrHash::from_bytes([6; 32]),
        schema_version: 1,
        ir_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").unwrap(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: vec![6],
        ir_json: "{}".to_owned(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: now,
        created_by: ActorRef::system(),
    };
    h.store.put_bundle(&bundle).await.unwrap();
    let run = ProbeRun {
        probe_id: run_id(n),
        bundle_hash: PROBE_BUNDLE,
    };
    let rows = ProbeRows {
        probe_id: run.probe_id,
        bundle_hash: PROBE_BUNDLE,
        tool_server: desired("fort-probe", &h.spec),
        agents: Vec::new(),
    };
    let ids = h.store.create_rows(&rows, now).await.unwrap();
    (h.spec.id, h.spec.project) = (ids.tool_server, ids.project);
    h.spec.probe = Some(run);
    // The row holds the completed probe spec, as the probe deployment writes it.
    let q = ToolServerQuery {
        org: OrgId::default(),
        project: Some(ids.project),
        include_deleted: false,
        page: Page::first(10),
    };
    let row = h.store.list(q).await.unwrap().items.remove(0);
    set_spec(&*h.store, &row, &h.spec).await;
    (h, run)
}

/// The labels of every container Docker lists for `filter`.
async fn labelled(h: &Harness, filter: &str) -> Vec<(String, HashMap<String, String>)> {
    let all = h.docker.list_containers(filter).await.unwrap();
    all.into_iter().map(|c| (c.id, c.labels)).collect()
}

/// A container made directly through Docker with `labels`.
async fn foreign(h: &Harness, name: &str, labels: HashMap<String, String>) -> String {
    let body = ContainerCreateBody {
        labels: Some(labels),
        ..ContainerCreateBody::default()
    };
    let id = h.docker.create_container(name, &body).await.unwrap();
    h.docker.start_container(&id).await.unwrap();
    id
}

#[tokio::test(start_paused = true)]
async fn probe_tool_server_uses_probe_bundle() {
    // A probe spec deploys with no active-bundle lookup: labelled with its run, and its
    // `tool_server_deployed` names the probe bundle, never the active one.
    let (h, run) = probe_harness(7).await;
    healthy(&h).await;
    let mine = labelled(&h, &format!("fort.io/probe={}", run.probe_id)).await;
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert_eq!(mine[0].1["fort.io/apply-id"], run.probe_id.to_string());
    let deployed: Vec<BundleHash> = h
        .bodies()
        .into_iter()
        .filter_map(|b| match b {
            EntryBody::ToolServerDeployed(ToolServerDeployed { bundle_hash, .. }) => {
                Some(bundle_hash)
            }
            _ => None,
        })
        .collect();
    assert_eq!(deployed, vec![PROBE_BUNDLE]);
    assert_ne!(PROBE_BUNDLE, BUNDLE);
}

#[tokio::test(start_paused = true)]
async fn probe_spec_mismatch_refused() {
    // A `fort-probe` spec that names no run, and a run on another project's spec, are refused.
    let (h, run) = probe_harness(7).await;
    let mut unnamed = h.spec.clone();
    unnamed.probe = None;
    assert!(matches!(
        h.host.ensure(&unnamed).await,
        Err(ToolHostError::Store)
    ));
    let plain = Harness::new().await;
    let mut named = plain.spec.clone();
    named.probe = Some(run);
    assert!(matches!(
        plain.host.ensure(&named).await,
        Err(ToolHostError::Store)
    ));
    assert!(h.docker.containers().is_empty() && plain.docker.containers().is_empty());
}

#[tokio::test(start_paused = true)]
async fn remove_probe_after_restart() {
    // A new host with no actor removes the run's container by its label value only; another
    // run's container, and one with the label that Fort does not manage, are left alone.
    let (mut h, run) = probe_harness(7).await;
    healthy(&h).await;
    let cid = h.docker.containers()[0].id.clone();
    let mut other = h.docker.containers()[0].labels.clone();
    other.insert("fort.io/probe".into(), run_id(8).to_string());
    let other = foreign(&h, "fort-probe-other", other).await;
    let unmanaged: HashMap<String, String> =
        HashMap::from([("fort.io/probe".to_owned(), run.probe_id.to_string())]);
    let unmanaged = foreign(&h, "not-fort", unmanaged).await;
    h.restart();
    assert_eq!(h.host.remove_probe(&run.probe_id).await.unwrap(), 1);
    let left: Vec<String> = h.docker.containers().into_iter().map(|c| c.id).collect();
    assert!(!left.contains(&cid), "{left:?}");
    assert!(
        left.contains(&other) && left.contains(&unmanaged),
        "{left:?}"
    );
    assert!(h.bodies().iter().any(|b| matches!(b,
        EntryBody::ToolServerStopped(ToolServerStopped { container_id, cause })
            if *container_id == cid && *cause == ToolStopCause::Orphan)));
    // Nothing left of the run: idempotent, zero removed.
    assert_eq!(h.host.remove_probe(&run.probe_id).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn remove_probe_stops_the_container_with_a_short_grace() {
    // The probe's container holds nothing worth a long shutdown, and the start-up cleanup that
    // removes it delays the reconciler's start: it never gets the tool servers' 10 s grace.
    let (mut h, run) = probe_harness(7).await;
    healthy(&h).await;
    h.restart();
    h.host.remove_probe(&run.probe_id).await.unwrap();
    let graces = h.docker.stop_graces();
    assert_eq!(graces.len(), 1, "{graces:?}");
    assert!(graces[0] <= std::time::Duration::from_secs(1), "{graces:?}");
}

#[tokio::test(start_paused = true)]
async fn remove_probe_through_dyn_toolhost() {
    // The reconciler holds `Arc<dyn ToolHost>`: the override, not the trait's refusing default,
    // must answer there.
    let (mut h, run) = probe_harness(7).await;
    healthy(&h).await;
    h.restart();
    let host: &dyn ToolHost = &h.host;
    assert_eq!(host.remove_probe(&run.probe_id).await.unwrap(), 1);
    assert!(h.docker.containers().is_empty());
}

#[tokio::test(start_paused = true)]
async fn remove_probe_fails_closed() {
    // A listing error, a removal error, or a container still listed afterwards is an error,
    // so the reconciler keeps the run's rows (and `RunProbe` stays refused).
    let (mut h, run) = probe_harness(7).await;
    healthy(&h).await;
    h.restart();
    h.docker.fail(ListContainers, DockerError::Unavailable);
    assert!(h.host.remove_probe(&run.probe_id).await.is_err());
    h.docker.heal(ListContainers);
    h.docker.fail(RemoveContainer, DockerError::Failed);
    assert!(h.host.remove_probe(&run.probe_id).await.is_err());
    // Docker answers "not found" but the container is still there: not confirmed, an error.
    h.docker.fail(RemoveContainer, DockerError::NotFound);
    assert!(h.host.remove_probe(&run.probe_id).await.is_err());
    h.docker.heal(RemoveContainer);
    assert_eq!(h.host.remove_probe(&run.probe_id).await.unwrap(), 1);
}

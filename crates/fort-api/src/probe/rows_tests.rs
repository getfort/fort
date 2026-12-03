use fort_core::policy_ir::{AgentKey, ProjectName};
use fort_core::runtime::ApplyId;
use fort_core::toolhost::ToolServerId;
use fort_core::{AgentId, AgentRef, ProjectId};
use fort_store::repos::ProbeRepo;
use fort_store::types::{Desired, ProbeIds};
use ulid::Ulid;

use super::*;
use crate::probe::template::{self, TemplateInputs};
use crate::services::test_world::world;

const IMAGE: &str = "ghcr.io/getfort/fort-probe@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn services() -> Arc<Services> {
    world().deps.services_handle().unwrap().0
}

fn files(probe_id: &str) -> Vec<(String, String)> {
    template::files(&TemplateInputs {
        image: IMAGE,
        probe_id,
        plan_a: "UExBTkE=",
        plan_b: "UExBTkI=",
        escape: None,
    })
}

fn probe_id() -> ApplyId {
    ApplyId::from_ulid(Ulid::generate())
}

/// The ids `create_rows` would return for the built rows.
fn ids(built: &Built) -> ProbeIds {
    let project_id = ProjectId::from_ulid(Ulid::generate());
    let name = ProjectName::new(PROJECT).unwrap();
    let agents = built
        .rows
        .agents
        .iter()
        .map(|a| {
            let r = AgentRef {
                id: AgentId::from_ulid(Ulid::generate()),
                project_id,
                project_name: name.clone(),
                name: a.key.agent.clone(),
            };
            (a.key.clone(), r)
        })
        .collect();
    ProbeIds {
        probe_id: built.rows.probe_id,
        project: project_id,
        tool_server: ToolServerId::from_ulid(Ulid::generate()),
        agents,
    }
}

#[tokio::test]
async fn the_template_compiles_with_only_e0209_lifted() {
    let s = services();
    let id = probe_id();
    let built = build(&s, files(&id.to_string()), id).await.unwrap();
    assert_eq!(built.rows.probe_id, id);
    assert_eq!(built.rows.bundle_hash, built.ir.bundle_hash);
    assert_eq!(built.stored.hash, built.ir.bundle_hash);
    assert_eq!(built.rows.tool_server.name.as_str(), "probe");
    assert_eq!(built.rows.tool_server.desired, Desired::Present);
    let names: Vec<String> = built
        .rows
        .agents
        .iter()
        .map(|a| a.key.to_string())
        .collect();
    assert_eq!(names, ["fort-probe/probe-a", "fort-probe/probe-b"]);
    assert!(
        built
            .rows
            .agents
            .iter()
            .all(|a| a.image.to_string() == IMAGE)
    );
}

#[tokio::test]
async fn a_user_bundle_cannot_use_the_reserved_project() {
    // The same files through the ordinary environment (E0209 not lifted) are refused, so the
    // lifted flag is the only thing that lets the probe project compile.
    let s = services();
    let mut env = super::env(&s);
    env.allow_reserved_projects = false;
    let dir = std::env::temp_dir().join(format!("fort-probe-test-{}", Ulid::generate()));
    for (rel, text) in files("01J") {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    let got = compile(&BundleSource::Dir(dir.clone()), &env);
    let _ = std::fs::remove_dir_all(dir);
    assert!(got.is_err());
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_spec_carries_probe_identity() {
    let s = services();
    let id = probe_id();
    let built = build(&s, files(&id.to_string()), id).await.unwrap();
    let ids = ids(&built);
    let d = deployment(&s, &built.ir, &ids).unwrap();
    // The invariant DockerToolHost::context enforces: a fort-probe project's spec names its run.
    assert_eq!(d.project.name.as_str(), PROJECT);
    assert!(d.project.name.is_probe());
    let probe = d.tool_server.probe.unwrap();
    assert_eq!(probe.probe_id, id);
    assert_eq!(probe.bundle_hash, built.ir.bundle_hash);
    assert_eq!(d.tool_server.project, ids.project);
    assert_eq!(d.tool_server.id, ids.tool_server);
    // apply_tools::spec alone says `None`: a deployment built from it would be refused.
    let project = super::project(&built.ir).unwrap();
    let plain = spec(
        ids.tool_server,
        ids.project,
        project.tool_servers.values().next().unwrap(),
    );
    assert!(plain.probe.is_none());
    // Each agent is deployed at generation 1 by `system`, under the run's id.
    assert_eq!(d.agents.len(), 2);
    for a in &d.agents {
        assert_eq!(a.apply_id, id);
        assert!(a.applied_by.is_system());
        assert_eq!(a.bundle_hash, built.ir.bundle_hash);
        assert_eq!(a.generation, Generation::FIRST);
    }
    let _: &AgentKey = &built.rows.agents[0].key;
}

// contract: TRU-003
#[tokio::test]
async fn the_tool_server_row_holds_exactly_the_spec_the_deploy_hands_the_tool_host() {
    // #211's VM run 6: the row kept `create_rows`' placeholder `{}`, the tool host found the
    // server not wanted, and every probe deploy failed before a sandbox existed.
    let w = world();
    let s = w.deps.services_handle().unwrap().0;
    let id = probe_id();
    let built = build(&s, files(&id.to_string()), id).await.unwrap();
    w.store.put_bundle(&built.stored).await.unwrap();
    let ids = w
        .store
        .create_rows(&built.rows, fort_core::TimestampMs::from_millis(1))
        .await
        .unwrap();
    let d = deployment(&s, &built.ir, &ids).unwrap();
    store_tool_spec(&s, &d.tool_server).await.unwrap();
    let q = fort_store::types::ToolServerQuery {
        org: fort_core::OrgId::default(),
        project: Some(ids.project),
        include_deleted: false,
        page: fort_store::types::Page::first(fort_store::types::MAX_PAGE_LIMIT),
    };
    let rows = fort_store::repos::ToolServerRepo::list(&*w.store, q)
        .await
        .unwrap()
        .items;
    let row = rows.iter().find(|r| r.id == ids.tool_server).unwrap();
    // The tool host's `wanted`: present, and the stored spec decodes to exactly the spec.
    assert_eq!(row.desired, Desired::Present);
    let stored: fort_toolhost::ToolServerSpec = serde_json::from_str(&row.spec_json).unwrap();
    assert_eq!(stored, d.tool_server);
    assert!(stored.probe.is_some(), "a fort-probe spec names its run");
    assert_eq!(row.spec_hash, d.tool_server.spec_hash(&[]));
    // Writing it again changes nothing, and is refused as no row updated.
    assert!(store_tool_spec(&s, &d.tool_server).await.is_err());
}

// contract: TRU-003
#[tokio::test]
async fn p05_reaches_the_gate_only_through_the_argument_conditioned_deny() {
    // design/01 §3.3: the deny-only `echo_denied` is in OpenShell's deny_rules, so OpenShell
    // refuses it before the gate. `echo`'s deny when `$.deny` is "yes" has a predicate, so `echo`
    // stays in the prefilter and that call reaches the gate, which denies it (deny > allow,
    // POL-008): P05's gate leg, where the forged x-fort-attest meets the gate's overwrite.
    let s = services();
    let id = probe_id();
    let built = build(&s, files(&id.to_string()), id).await.unwrap();
    let project = super::project(&built.ir).unwrap();
    assert_eq!(project.agents.len(), 2);
    for agent in project.agents.values() {
        let [t] = agent.runtime.tool_endpoints.as_slice() else {
            panic!("one tool endpoint: {:?}", agent.runtime.tool_endpoints)
        };
        let names = |set: &std::collections::BTreeSet<fort_core::policy_ir::ToolName>| {
            set.iter()
                .map(|n| n.as_str().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&t.denied_tools), ["echo_denied"]);
        assert_eq!(
            names(&t.prefilter_tools),
            ["echo", "echo_guarded", "report"]
        );
    }
}

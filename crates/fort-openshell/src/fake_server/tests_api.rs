//! The fake's API behaviour, each test named after the M0 evidence it reproduces.

use fort_core::runtime::{PolicyLoadStatus, SandboxPhase};
use tonic::Code;

use super::tests_support::*;
use crate::pb::openshell::sandbox::v1 as sb;
use crate::pb::openshell::v1;

const OP1: &str = "22222222-0000-4000-8000-000000000001";
const OP2: &str = "22222222-0000-4000-8000-000000000002";
const OP3: &str = "22222222-0000-4000-8000-000000000003";

#[tokio::test]
async fn fake_server_request_id_replay_returns_same_response() {
    // contract: RTM-006
    let s = server().await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;

    // CreateSandbox, then the same request again as if the first answer was lost (L-G3).
    // Many labels: map fields are encoded in hash order, which must not change the digest.
    let labels = [
        ("l0", "v0"),
        ("l1", "v1"),
        ("l2", "v2"),
        ("l3", "v3"),
        ("l4", "v4"),
    ];
    let first = c.create_sandbox(create("g3", OP1, &labels)).await;
    let again = c.create_sandbox(create("g3", OP1, &labels)).await;
    let (first, again) = (first.unwrap().into_inner(), again.unwrap().into_inner());
    assert_eq!(first, again, "the identical response");
    assert_eq!(s.sandboxes().len(), 1, "one effect");

    let update = |rid: &str, egress: &str| v1::UpdateConfigRequest {
        workspace_scope: ws(WS),
        sandbox: "g3".to_owned(),
        policy: Some(policy(&["/tmp"], egress)),
        request_id: rid.to_owned(),
        ..Default::default()
    };
    let u1 = c.update_config(update(OP2, "arc_egress_b")).await;
    let u2 = c.update_config(update(OP2, "arc_egress_b")).await;
    let (u1, u2) = (u1.unwrap().into_inner(), u2.unwrap().into_inner());
    assert_eq!((u1.version, &u1), (2, &u2));
    assert_eq!(s.sandboxes()[0].revisions.len(), 2, "one new revision");

    let delete = v1::DeleteSandboxRequest {
        workspace_scope: ws(WS),
        name: "g3".to_owned(),
        request_id: OP3.to_owned(),
        ..Default::default()
    };
    let d1 = c.delete_sandbox(delete.clone()).await.unwrap().into_inner();
    let d2 = c.delete_sandbox(delete).await.unwrap().into_inner();
    assert_eq!(d1, d2);
    assert_eq!(d1.outcome, i32::from(v1::DeletionOutcome::Accepted));

    let replayed: Vec<_> = s
        .requests()
        .iter()
        .filter(|r| r.replayed)
        .map(|r| r.rpc.clone())
        .collect();
    assert_eq!(replayed, ["CreateSandbox", "UpdateConfig", "DeleteSandbox"]);

    // The same id with another payload.
    let err = c
        .update_config(update(OP2, "arc_egress_c"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(
        err.message(),
        "request_id was already used with a different payload"
    );
}

#[tokio::test]
async fn fake_server_records_labels() {
    // contract: RTM-001
    let s = server().await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    workspace(&mut c, "sre").await;
    let labels = [
        ("fort.io/managed-by", "fortd"),
        ("fort.io/agent", "01HZY"),
        ("fort.io/generation", "3"),
    ];
    c.create_sandbox(create("a1", OP1, &labels)).await.unwrap();
    let mut other = create(
        "a2",
        OP2,
        &[("fort.io/managed-by", "fortd"), ("fort.io/agent", "other")],
    );
    other.workspace_scope = ws("sre");
    c.create_sandbox(other).await.unwrap();

    let recorded = &s.requests()[2];
    assert_eq!(
        recorded
            .labels
            .get("fort.io/generation")
            .map(String::as_str),
        Some("3")
    );
    assert_eq!(
        recorded
            .annotations
            .get("fort.io/op-id")
            .map(String::as_str),
        Some(OP1)
    );
    let got = c
        .get_sandbox(v1::GetSandboxRequest {
            workspace_scope: ws(WS),
            name: "a1".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    let meta = got.sandbox.and_then(|s| s.metadata).unwrap();
    assert_eq!(
        meta.labels.get("fort.io/agent").map(String::as_str),
        Some("01HZY")
    );

    // L-B3: one selector across workspaces.
    let list = v1::ListSandboxesRequest {
        workspace_scope: all_ws(),
        label_selector: "fort.io/managed-by=fortd,fort.io/agent=01HZY".to_owned(),
        ..Default::default()
    };
    let found = c.list_sandboxes(list).await.unwrap().into_inner().sandboxes;
    assert_eq!(found.len(), 1);
    assert_eq!(
        s.sandboxes()
            .iter()
            .find(|x| x.name == "a1")
            .map(|x| x.labels.len()),
        Some(3)
    );
}

#[tokio::test]
async fn openshell_server_l_b1_operator_mtls_only() {
    let s = server().await;
    assert!(
        client_as(&s, Who::Operator)
            .await
            .get_gateway_info(v1::GetGatewayInfoRequest {})
            .await
            .is_ok()
    );
    for who in [Who::User, Who::Nobody] {
        let err = client_as(&s, who)
            .await
            .get_gateway_info(v1::GetGatewayInfoRequest {})
            .await
            .unwrap_err();
        assert_eq!(
            (err.code(), err.message()),
            (Code::Unauthenticated, "missing authorization header")
        );
    }
}

#[tokio::test]
async fn openshell_server_l_b3_label_selectors() {
    let s = server().await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    c.create_sandbox(create("b1", OP1, &[("fort.io/agent", "b1")]))
        .await
        .unwrap();
    let list = |sel: &str| v1::ListSandboxesRequest {
        workspace_scope: all_ws(),
        label_selector: sel.to_owned(),
        ..Default::default()
    };
    let n = c
        .list_sandboxes(list("fort.io/agent=d3,fort.io/agent=b1"))
        .await
        .unwrap()
        .into_inner()
        .sandboxes
        .len();
    assert_eq!(n, 1, "the last duplicate key wins");
    for bad in [
        "fort.io/agent!=x",
        "fort.io/agent in (b1,d3)",
        "fort.io/agent",
    ] {
        assert_eq!(
            c.list_sandboxes(list(bad)).await.unwrap_err().code(),
            Code::InvalidArgument,
            "{bad}"
        );
    }
}

#[tokio::test]
async fn openshell_server_l_b4_name_limit() {
    let s = server().await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    assert!(
        c.create_sandbox(create("a234567890123456789", OP1, &[]))
            .await
            .is_ok()
    );
    let err = c
        .create_sandbox(create("a2345678901234567890", OP2, &[]))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn openshell_server_l_b5_nonempty_workspace() {
    let (s, mut c) = with_sandbox("b5").await;
    let del = v1::DeleteWorkspaceRequest {
        name: WS.to_owned(),
        ..Default::default()
    };
    let err = c.delete_workspace(del.clone()).await.unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(err.message().contains("still contains resources"));
    let d = v1::DeleteSandboxRequest {
        workspace_scope: ws(WS),
        name: "b5".to_owned(),
        ..Default::default()
    };
    c.delete_sandbox(d).await.unwrap();
    assert_eq!(
        c.delete_workspace(del).await.unwrap().into_inner().outcome,
        i32::from(v1::DeletionOutcome::Completed)
    );
    assert!(s.sandboxes().is_empty());
}

#[tokio::test]
async fn openshell_server_l_g1_revision_one_is_synchronous() {
    let (_s, mut c) = with_sandbox("g1").await;
    let status = |v: u32| v1::GetSandboxPolicyStatusRequest {
        workspace_scope: ws(WS),
        sandbox: "g1".to_owned(),
        version: v,
        ..Default::default()
    };
    let rev = c
        .get_sandbox_policy_status(status(0))
        .await
        .unwrap()
        .into_inner()
        .revision
        .unwrap();
    assert_eq!(
        (rev.version, rev.status),
        (1, i32::from(v1::PolicyStatus::Pending))
    );
    assert!(
        rev.provenance.is_empty(),
        "create annotations are not revision-1 provenance"
    );

    let update = |rid: &str, version: u64| v1::UpdateConfigRequest {
        workspace_scope: ws(WS),
        sandbox: "g1".to_owned(),
        policy: Some(policy(&["/tmp"], "arc_egress_b")),
        annotations: map(&[("fort.io/op-id", rid), ("internal.openshell.ai/x", "y")]),
        expected_resource_version: version,
        request_id: rid.to_owned(),
        ..Default::default()
    };
    let err = c.update_config(update(OP2, 42)).await.unwrap_err();
    assert_eq!(err.code(), Code::Aborted, "stale expected_resource_version");
    c.update_config(update(OP3, 1)).await.unwrap();
    let rev2 = c
        .get_sandbox_policy_status(status(2))
        .await
        .unwrap()
        .into_inner()
        .revision
        .unwrap();
    assert_eq!(
        rev2.provenance,
        map(&[("fort.io/op-id", OP3)]),
        "internal.* excluded"
    );
}

#[tokio::test]
async fn openshell_server_l_g4_network_only_hot_reload() {
    let (s, mut c) = with_sandbox("g4").await;
    s.load_policy(WS, "g4", 1).unwrap();
    s.set_phase(WS, "g4", SandboxPhase::Ready).unwrap();
    let update = |rid: &str, p| v1::UpdateConfigRequest {
        workspace_scope: ws(WS),
        sandbox: "g4".to_owned(),
        policy: Some(p),
        request_id: rid.to_owned(),
        ..Default::default()
    };

    let r = c
        .update_config(update(OP1, policy(&["/tmp"], "arc_egress_b")))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        s.sandboxes()[0].revisions[1].status,
        PolicyLoadStatus::Pending
    );
    s.load_policy(WS, "g4", r.version).unwrap();
    let after = &s.sandboxes()[0];
    assert_eq!(
        (
            after.current_policy_version,
            after.restart_count,
            after.phase
        ),
        (2, 0, SandboxPhase::Ready)
    );

    let mut process = policy(&["/tmp"], "arc_egress_b");
    process.process = None;
    let err = c.update_config(update(OP2, process)).await.unwrap_err();
    assert_eq!(
        err.message(),
        "process policy cannot be changed on a live sandbox (applied at startup)"
    );
    let err = c
        .update_config(update(OP3, policy(&[], "arc_egress_b")))
        .await
        .unwrap_err();
    assert_eq!(
        err.message(),
        "filesystem read_write path '/tmp' cannot be removed on a live sandbox"
    );
    let added = c
        .update_config(update(
            "33333333-0000-4000-8000-000000000004",
            policy(&["/tmp", "/var"], "arc_egress_b"),
        ))
        .await;
    assert_eq!(
        added.unwrap().into_inner().version,
        3,
        "an added path is accepted"
    );
}

#[tokio::test]
async fn openshell_server_l_g5_name_reusable_after_delete() {
    let (s, mut c) = with_sandbox("g5").await;
    let d = v1::DeleteSandboxRequest {
        workspace_scope: ws(WS),
        name: "g5".to_owned(),
        ..Default::default()
    };
    c.delete_sandbox(d).await.unwrap();
    c.create_sandbox(create("g5", OP2, &[])).await.unwrap();
    assert_eq!(s.sandboxes().len(), 1);
}

#[tokio::test]
async fn openshell_server_fail_next_and_unimplemented() {
    let (s, mut c) = with_sandbox("f1").await;
    s.fail_next("GetSandbox", Code::Unavailable, "down", 1);
    let get = || v1::GetSandboxRequest {
        workspace_scope: ws(WS),
        name: "f1".to_owned(),
    };
    assert_eq!(
        c.get_sandbox(get()).await.unwrap_err().code(),
        Code::Unavailable
    );
    assert!(c.get_sandbox(get()).await.is_ok());
    let exec = c.health(v1::HealthRequest {}).await.unwrap_err();
    assert_eq!(exec.code(), Code::Unimplemented);
}

#[test]
fn openshell_server_policy_hash_ignores_map_order() {
    let names = ["a", "b", "c", "d", "e", "f", "g", "h"];
    let mut forward = policy(&["/tmp"], "x");
    let mut backward = policy(&["/tmp"], "x");
    forward.network_policies.clear();
    backward.network_policies.clear();
    for n in names {
        forward
            .network_policies
            .insert(n.to_owned(), sb::NetworkPolicyRule::default());
    }
    for n in names.iter().rev() {
        backward
            .network_policies
            .insert((*n).to_owned(), sb::NetworkPolicyRule::default());
    }
    let hash = |p| super::state::policy_hash(Some(p));
    assert_eq!(hash(&forward), hash(&backward));
}

#[tokio::test]
async fn openshell_server_list_page_size_rules() {
    let s = server().await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    for i in 0..101 {
        let name = format!("s{i}");
        let rid = format!("77777777-0000-4000-8000-{i:012}");
        c.create_sandbox(create(&name, &rid, &[])).await.unwrap();
    }
    let list = |size: i32| v1::ListSandboxesRequest {
        workspace_scope: ws(WS),
        page_size: size,
        ..Default::default()
    };
    let first = c.list_sandboxes(list(0)).await.unwrap().into_inner();
    assert_eq!(
        (first.sandboxes.len(), first.next_page_token.is_empty()),
        (100, false)
    );
    let err = c.list_sandboxes(list(-1)).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    let all = c.list_sandboxes(list(5000)).await.unwrap().into_inner();
    assert_eq!(all.sandboxes.len(), 101, "capped at 1000, so one page here");
}

#[tokio::test]
async fn openshell_server_update_config_answers_merged_annotations() {
    let (_s, mut c) = with_sandbox("u1").await;
    let update = v1::UpdateConfigRequest {
        workspace_scope: ws(WS),
        sandbox: "u1".to_owned(),
        policy: Some(policy(&["/tmp"], "arc_egress_b")),
        annotations: map(&[("fort.io/agent-id", "01HZY")]),
        ..Default::default()
    };
    let r = c.update_config(update).await.unwrap().into_inner();
    let keys: Vec<&str> = {
        let mut k: Vec<&str> = r.annotations.keys().map(String::as_str).collect();
        k.sort_unstable();
        k
    };
    assert_eq!(
        keys,
        ["fort.io/agent-id", "fort.io/op-id"],
        "create and update annotations"
    );
}

//! `PolicyService`'s four reads with and without `project`, through `router()` (SPA-621): a
//! project admin can read, dry-run and apply a change of their project; a change touching a
//! global file still needs a global binding; an unset project is a global read, as before.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use fort_core::identity::{Permission, Scope};
use fort_proto::v1::{
    ApplyBundleRequest, ApplyBundleResponse, DiffBundleRequest, DiffBundleResponse, ErrorCode,
    GetActiveBundleRequest, GetActiveBundleResponse, GetRuleRequest, GetRuleResponse,
    ValidateBundleRequest, ValidateBundleResponse,
};
use tonic::{Code, Status};

use super::super::apply_tests::{APPLY, active_hash, admin, apply, req};
use super::super::project_tests::project_id;
use super::super::test_world::{Files, World, projects, source, with_agent};
use crate::error::tests::detail_of;

const VALIDATE: &str = "/fort.v1.PolicyService/ValidateBundle";
const DIFF: &str = "/fort.v1.PolicyService/DiffBundle";
const ACTIVE: &str = "/fort.v1.PolicyService/GetActiveBundle";
const RULE: &str = "/fort.v1.PolicyService/GetRule";

/// `fort.yaml` with `root` appended, `billing` {b1} and `sre` {s1}.
fn two(root: &str, b1: &str, s1: &str) -> Files {
    let mut f = with_agent(projects(&["billing", "sre"]), "billing", "b1", b1);
    f = with_agent(f, "sre", "s1", s1);
    if !root.is_empty() {
        f.insert(
            "fort.yaml",
            format!("kind: Bundle\nschema_version: 1\n{root}"),
        );
    }
    f
}

/// `two("", "", "")` applied by caller 1, and caller 2 bound as an admin of `sre` only.
async fn sre_admin() -> World {
    let w = admin();
    apply(&w, &two("", "", ""), "").await.unwrap();
    let sre = project_id(&w.store, "sre").await;
    for p in Permission::ALL {
        w.authz.grant(2, p, Scope::Project(sre));
    }
    w
}

async fn one<M: prost::Message + Default>(
    w: &World,
    path: &str,
    r: &impl prost::Message,
) -> Result<M, Status> {
    w.call_as::<M>(2, path, r).await.map(|mut v| v.remove(0))
}

/// The scopes a `PERMISSION_DENIED` names.
fn denied_scopes(st: &Status) -> Vec<String> {
    assert_eq!(st.code(), Code::PermissionDenied, "{st:?}");
    detail_of(st)
        .missing_permissions
        .into_iter()
        .map(|m| m.scope)
        .collect()
}

fn active_req(project: &str) -> GetActiveBundleRequest {
    GetActiveBundleRequest {
        include_source: false,
        project: project.to_owned(),
    }
}

/// `files` applied (or dry-run) by caller 2 over the hash caller 2 read with `project = sre`.
async fn apply_as_sre(
    w: &World,
    files: &Files,
    dry_run: bool,
) -> Result<ApplyBundleResponse, Status> {
    let a: GetActiveBundleResponse = one(w, ACTIVE, &active_req("sre")).await?;
    let r = ApplyBundleRequest {
        dry_run,
        ..req(files, &a.bundle_hash, "")
    };
    one(w, APPLY, &r).await
}

// contract: RBAC-005
#[tokio::test]
async fn spa621_project_admin_dry_runs_and_applies_a_project_change() {
    let w = sre_admin().await;
    let a: GetActiveBundleResponse = one(&w, ACTIVE, &active_req("sre")).await.unwrap();
    assert_eq!(a.bundle_hash, active_hash(&w).await);
    // Counts are the project's own.
    assert_eq!((a.project_count, a.agent_count), (1, 1));
    let changed = two("", "", "description: moved\n");
    let dry = apply_as_sre(&w, &changed, true).await.unwrap();
    assert!(dry.apply_id.is_empty());
    let diff: DiffBundleResponse = one(
        &w,
        DIFF,
        &DiffBundleRequest {
            bundle: source(&changed),
            project: "sre".to_owned(),
        },
    )
    .await
    .unwrap();
    let d = diff.diff.unwrap();
    assert_eq!(d.agents.len(), 1);
    assert_eq!(d.agents[0].project, "sre");
    let done = apply_as_sre(&w, &changed, false).await.unwrap();
    assert_eq!(active_hash(&w).await, done.bundle_hash);
}

// contract: RBAC-005
#[tokio::test]
async fn spa621_a_change_touching_a_global_file_needs_a_global_binding() {
    let w = sre_admin().await;
    let before = active_hash(&w).await;
    let global = two("description: moved\n", "", "description: moved\n");
    for dry_run in [true, false] {
        let st = apply_as_sre(&w, &global, dry_run).await.unwrap_err();
        assert!(denied_scopes(&st).iter().any(|s| s == "global"), "{st:?}");
    }
    // Another project's change is refused the same way.
    let foreign = two("", "description: moved\n", "description: moved\n");
    let st = apply_as_sre(&w, &foreign, true).await.unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    assert_eq!(active_hash(&w).await, before);
    // A project read of the diff never says whether the global file changed.
    let diff: DiffBundleResponse = one(
        &w,
        DIFF,
        &DiffBundleRequest {
            bundle: source(&global),
            project: "sre".to_owned(),
        },
    )
    .await
    .unwrap();
    assert!(!diff.diff.unwrap().global_sections_changed);
}

// contract: RBAC-003
#[tokio::test]
async fn spa621_unset_project_is_a_global_read() {
    let w = sre_admin().await;
    let files = two("", "", "");
    let unset = [
        one::<GetActiveBundleResponse>(&w, ACTIVE, &active_req(""))
            .await
            .map(drop),
        one::<ValidateBundleResponse>(
            &w,
            VALIDATE,
            &ValidateBundleRequest {
                bundle: source(&files),
                project: String::new(),
            },
        )
        .await
        .map(drop),
        one::<DiffBundleResponse>(
            &w,
            DIFF,
            &DiffBundleRequest {
                bundle: source(&files),
                project: String::new(),
            },
        )
        .await
        .map(drop),
        one::<GetRuleResponse>(
            &w,
            RULE,
            &GetRuleRequest {
                bundle_hash: String::new(),
                rule_id: "sre/agents/s1#r".to_owned(),
                project: String::new(),
            },
        )
        .await
        .map(drop),
    ];
    for r in unset {
        assert_eq!(denied_scopes(&r.unwrap_err()), ["global"]);
    }
    // Another project is refused; a global holder still reads with no project.
    let st = one::<GetActiveBundleResponse>(&w, ACTIVE, &active_req("billing"))
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    let all: GetActiveBundleResponse = w.unary(ACTIVE, &active_req("")).await.unwrap();
    assert_eq!((all.project_count, all.agent_count), (2, 2));
}

#[tokio::test]
async fn spa621_project_reads_keep_that_projects_files() {
    let w = sre_admin().await;
    let st = one::<GetActiveBundleResponse>(
        &w,
        ACTIVE,
        &GetActiveBundleRequest {
            include_source: true,
            project: "sre".to_owned(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(st.code(), Code::InvalidArgument);
    let broken = two("", "bogus: 1\n", "bogus: 1\n");
    let v: ValidateBundleResponse = one(
        &w,
        VALIDATE,
        &ValidateBundleRequest {
            bundle: source(&broken),
            project: "sre".to_owned(),
        },
    )
    .await
    .unwrap();
    assert!(!v.ok);
    assert!(v.hidden_diagnostics >= 1);
    assert!(!v.diagnostics.is_empty());
    assert!(
        v.diagnostics
            .iter()
            .all(|d| d.file.starts_with("projects/sre/"))
    );
    let st = one::<DiffBundleResponse>(
        &w,
        DIFF,
        &DiffBundleRequest {
            bundle: source(&broken),
            project: "sre".to_owned(),
        },
    )
    .await
    .unwrap_err();
    let d = detail_of(&st);
    assert_eq!(d.code(), ErrorCode::BundleInvalid);
    assert!(
        d.diagnostics
            .iter()
            .all(|d| d.file.starts_with("projects/sre/"))
    );
    let st = one::<GetRuleResponse>(
        &w,
        RULE,
        &GetRuleRequest {
            bundle_hash: String::new(),
            rule_id: "billing/agents/b1#r".to_owned(),
            project: "sre".to_owned(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(st.code(), Code::InvalidArgument);
}

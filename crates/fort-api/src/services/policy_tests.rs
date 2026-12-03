//! `PolicyService`'s read side through `router()`: validate, diff, the active bundle and rules.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use fort_core::identity::{Permission, Scope};
use fort_core::policy_ir::PolicyIr;
use fort_core::provider::ProviderProfiles as _;
use fort_core::runtime::ApplyId;
use fort_core::{ActorRef, BundleHash, EngineId, OrgId, TimestampMs};
use fort_proto::v1::{
    BundleFormat, BundleSource as ProtoBundleSource, ChangeKind, DiagnosticSeverity,
    DiffBundleRequest, DiffBundleResponse, ErrorCode, GetActiveBundleRequest,
    GetActiveBundleResponse, GetRuleRequest, GetRuleResponse, RuntimeEffect, ValidateBundleRequest,
    ValidateBundleResponse,
};
use fort_store::repos::BundleRepo;
use fort_store::types::{CommitApply, Desired, DesiredProject, StageApply, StoredBundle};
use fort_warden_policy::{BundleSource, CompileEnv, ReferenceEngine, compile};
use tonic::Code;

use super::test_world::{FakeProfiles, Files, World, projects, source, tar, with_agent, world};
use crate::error::tests::detail_of;

const VALIDATE: &str = "/fort.v1.PolicyService/ValidateBundle";
const DIFF: &str = "/fort.v1.PolicyService/DiffBundle";
const ACTIVE: &str = "/fort.v1.PolicyService/GetActiveBundle";
const RULE: &str = "/fort.v1.PolicyService/GetRule";

const GUARD: &str = "sre/rulesets/guard#never-delete";
const SPARE: &str = "sre/rulesets/spare#spare-rule";

/// Adds tool server `ops` (one governed CIDR) and rulesets `guard` and `spare` to project `p`.
pub fn with_ops(mut f: Files, p: &str) -> Files {
    let image = format!("ghcr.io/acme/ops@sha256:{}", "1".repeat(64));
    let server = format!(
        "kind: ToolServer\nname: ops\nimage: {image}\nlisten: {{ port: 8080, path: /mcp }}\n\
         backends:\n  - {{ cidr: 10.20.0.0/16 }}\ntools:\n  - {{ name: get_logs }}\n  \
         - {{ name: delete_pod, destructive: true }}\n"
    );
    let ruleset = |name: &str, id: &str, reason: &str| {
        format!(
            "kind: Ruleset\nname: {name}\nserver: ops\nrules:\n  - id: {id}\n    \
             tools: [delete_pod]\n    outcome: deny\n    reason: {reason}\n    \
             description: {name} rule\n"
        )
    };
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    f.insert(leak(format!("projects/{p}/tool-servers/ops.yaml")), server);
    let guard = ruleset("guard", "never-delete", "delete_forbidden");
    f.insert(leak(format!("projects/{p}/rulesets/guard.yaml")), guard);
    let spare = ruleset("spare", "spare-rule", "spare_reason");
    f.insert(leak(format!("projects/{p}/rulesets/spare.yaml")), spare);
    f
}

/// An agent of `p`, using `guard` on `ops` when `tools`.
pub fn agent(f: Files, p: &str, name: &str, tools: bool) -> Files {
    let extra = if tools {
        "tool_access:\n  - server: ops\n    rulesets: [guard]\n"
    } else {
        ""
    };
    with_agent(f, p, name, extra)
}

/// `sre` with `ops`, both rulesets, and agents `a1`, `a2` that both use `guard`; `billing` empty.
pub fn sre_bundle() -> Files {
    let f = with_ops(projects(&["billing", "sre"]), "sre");
    agent(agent(f, "sre", "a1", true), "sre", "a2", true)
}

fn local_env() -> CompileEnv {
    CompileEnv {
        engine: Arc::new(ReferenceEngine),
        provider_hosts: FakeProfiles.shipped_hosts(),
        provider_env_names: FakeProfiles.shipped_env_names(),
        server: None,
        allow_reserved_projects: false,
    }
}

/// Stores `files` as a bundle with a staged apply; commits it (active) when `activate`, else
/// aborts it (stored, inactive). Returns the hash, the IR and the apply id.
pub async fn store(w: &World, files: &Files, activate: bool) -> (BundleHash, PolicyIr, ApplyId) {
    let c = compile(&BundleSource::Tar(tar(files)), &local_env()).unwrap();
    let now = TimestampMs::from_millis(1_700_000_000_000);
    let by = ActorRef::principal("01JB8Z5Q3W4X6Y7Z8A9BCDEFG1".parse().unwrap());
    let active = BundleRepo::active(&*w.store, &OrgId::default())
        .await
        .unwrap();
    let apply_id = ApplyId::from_ulid(ulid::Ulid::generate());
    let bundle = StoredBundle {
        hash: c.ir.bundle_hash,
        ir_hash: c.ir.ir_hash,
        schema_version: 1,
        ir_version: c.ir.ir_version,
        compiler_version: c.ir.compiler_version.clone(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: c.tar.clone(),
        ir_json: serde_json::to_string(&c.ir).unwrap(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: now,
        created_by: by.clone(),
    };
    let stage = StageApply {
        apply_id,
        org_id: OrgId::default(),
        bundle,
        expected_active: active.map(|a| a.bundle_hash),
        applied_by: by,
        request_id: None,
        diff_json: "{}".into(),
        diff_version: 1,
        now,
        step_up_use: None,
    };
    w.store.stage_apply(stage).await.unwrap();
    if !activate {
        w.store.abort_apply(apply_id, "test", now).await.unwrap();
        return (c.ir.bundle_hash, c.ir, apply_id);
    }
    let projects = c.ir.projects.keys().map(|p| DesiredProject {
        name: p.clone(),
        desired: Desired::Present,
    });
    let record = super::test_world::system_draft(now);
    let commit = CommitApply {
        apply_id,
        org_id: OrgId::default(),
        projects: projects.collect(),
        agents: Vec::new(),
        tool_servers: Vec::new(),
        labels: Vec::new(),
        record,
        now,
    };
    w.store.commit_apply(commit).await.unwrap();
    (c.ir.bundle_hash, c.ir, apply_id)
}

/// A viewer: `policy:read` at global scope, no `policy:apply`.
fn viewer() -> World {
    let w = world();
    w.authz.grant(1, Permission::PolicyRead, Scope::Global);
    w
}

/// Two projects whose agents both carry an unknown key: one error in each project's file.
fn broken() -> Files {
    let f = projects(&["billing", "sre"]);
    let bad = "bogus: 1\n";
    with_agent(with_agent(f, "billing", "b1", bad), "sre", "s1", bad)
}

fn files_of(d: &[fort_proto::v1::Diagnostic]) -> Vec<&str> {
    d.iter().map(|x| x.file.as_str()).collect()
}

#[tokio::test]
async fn validate_and_diff_show_all_diagnostics_to_viewer() {
    let w = viewer();
    let req = ValidateBundleRequest {
        project: String::new(),
        bundle: source(&broken()),
    };
    let v: ValidateBundleResponse = w.unary(VALIDATE, &req).await.unwrap();
    assert!(!v.ok);
    let files = files_of(&v.diagnostics);
    assert!(
        files.contains(&"projects/billing/agents/b1.yaml"),
        "{files:?}"
    );
    assert!(files.contains(&"projects/sre/agents/s1.yaml"), "{files:?}");
    let req = DiffBundleRequest {
        project: String::new(),
        bundle: source(&broken()),
    };
    let err = w.unary::<DiffBundleResponse>(DIFF, &req).await.unwrap_err();
    let d = detail_of(&err);
    assert_eq!(files_of(&d.diagnostics), files);
}

#[tokio::test]
async fn validate_invalid_policy_is_ok_false() {
    let w = viewer();
    let req = ValidateBundleRequest {
        project: String::new(),
        bundle: source(&broken()),
    };
    let v: ValidateBundleResponse = w.unary(VALIDATE, &req).await.unwrap();
    assert!(!v.ok);
    assert!(v.bundle_hash.is_empty());
    let error = DiagnosticSeverity::Error as i32;
    assert!(v.diagnostics.iter().any(|d| d.severity == error));
    assert!(v.diagnostics.iter().all(|d| d.code.starts_with("POL-")));
    let req = ValidateBundleRequest {
        project: String::new(),
        bundle: source(&sre_bundle()),
    };
    let v: ValidateBundleResponse = w.unary(VALIDATE, &req).await.unwrap();
    assert!(v.ok, "{:?}", v.diagnostics);
    let hash = compile(&BundleSource::Tar(tar(&sre_bundle())), &local_env())
        .unwrap()
        .ir
        .bundle_hash;
    assert_eq!(v.bundle_hash, hash.prefixed());
}

#[tokio::test]
async fn diff_invalid_policy_is_bundle_invalid() {
    let w = viewer();
    let req = DiffBundleRequest {
        project: String::new(),
        bundle: source(&broken()),
    };
    let err = w.unary::<DiffBundleResponse>(DIFF, &req).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    let d = detail_of(&err);
    assert_eq!(d.code, ErrorCode::BundleInvalid as i32);
    assert!(!d.diagnostics.is_empty());
}

#[tokio::test]
async fn diff_bundle_lists_changes_against_active() {
    let w = viewer();
    let req = DiffBundleRequest {
        project: String::new(),
        bundle: source(&sre_bundle()),
    };
    // Nothing applied: every object is added.
    let d: DiffBundleResponse = w.unary(DIFF, &req).await.unwrap();
    assert_eq!(d.active_bundle_hash, "");
    let diff = d.diff.unwrap();
    assert_eq!(diff.projects.len(), 2);
    assert_eq!(diff.agents.len(), 2);
    assert!(diff.agents.iter().all(|a| a.kind == ChangeKind::Added as i32
        && a.effect == RuntimeEffect::Create as i32));
    assert_eq!(diff.tool_servers.len(), 1);
    assert_eq!(diff.tool_servers[0].name, "ops");
    // Against an active bundle with only `a1`: `a2` is added, nothing else changes.
    let older = with_ops(projects(&["billing", "sre"]), "sre");
    let (active, _, _) = store(&w, &agent(older, "sre", "a1", true), true).await;
    let d: DiffBundleResponse = w.unary(DIFF, &req).await.unwrap();
    assert_eq!(d.active_bundle_hash, active.prefixed());
    let diff = d.diff.unwrap();
    assert!(diff.projects.is_empty() && diff.tool_servers.is_empty());
    assert_eq!(diff.agents.len(), 1);
    assert_eq!(
        (
            diff.agents[0].project.as_str(),
            diff.agents[0].name.as_str()
        ),
        ("sre", "a2")
    );
    assert!(!diff.global_sections_changed);
}

#[tokio::test]
async fn bundle_format_tar_only() {
    let w = viewer();
    for format in [BundleFormat::TarGzip, BundleFormat::Unspecified] {
        let bundle = Some(ProtoBundleSource {
            format: format.into(),
            archive: tar(&sre_bundle()),
        });
        let v = ValidateBundleRequest {
            project: String::new(),
            bundle: bundle.clone(),
        };
        let err = w
            .unary::<ValidateBundleResponse>(VALIDATE, &v)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
        let fv = detail_of(&err).field_violations;
        assert_eq!(fv[0].field, "bundle.format");
        assert_eq!(fv[0].description, "bundle format not supported");
        let d = DiffBundleRequest {
            bundle,
            project: String::new(),
        };
        let err = w.unary::<DiffBundleResponse>(DIFF, &d).await.unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
    }
    let missing = ValidateBundleRequest {
        bundle: None,
        project: String::new(),
    };
    let err = w
        .unary::<ValidateBundleResponse>(VALIDATE, &missing)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn get_active_bundle_reports_the_active_bundle() {
    let w = viewer();
    let req = GetActiveBundleRequest {
        project: String::new(),
        include_source: false,
    };
    let err = w
        .unary::<GetActiveBundleResponse>(ACTIVE, &req)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    let files = sre_bundle();
    let (hash, _, apply_id) = store(&w, &files, true).await;
    let a: GetActiveBundleResponse = w.unary(ACTIVE, &req).await.unwrap();
    assert_eq!(a.bundle_hash, hash.prefixed());
    assert_eq!(
        (a.schema_version, a.engine_id.as_str()),
        (1, "cedar@4.14.0")
    );
    assert_eq!(a.apply_id, apply_id.to_string());
    let by = a.applied_by.unwrap();
    assert_eq!(by.id, "01JB8Z5Q3W4X6Y7Z8A9BCDEFG1");
    assert_eq!(by.display, "principal:01JB8Z5Q3W4X6Y7Z8A9BCDEFG1");
    assert_eq!(a.applied_time.unwrap().seconds, 1_700_000_000);
    assert_eq!(
        (a.project_count, a.agent_count, a.tool_server_count),
        (2, 2, 1)
    );
    assert!(a.source.is_none());
    let req = GetActiveBundleRequest {
        project: String::new(),
        include_source: true,
    };
    let a: GetActiveBundleResponse = w.unary(ACTIVE, &req).await.unwrap();
    let src = a.source.unwrap();
    assert_eq!(src.format, BundleFormat::Tar as i32);
    assert_eq!(src.archive, tar(&files));
}

fn rule_req(hash: &str, id: &str) -> GetRuleRequest {
    GetRuleRequest {
        project: String::new(),
        bundle_hash: hash.to_owned(),
        rule_id: id.to_owned(),
    }
}

#[tokio::test]
async fn get_rule_finds_a_ruleset_rule_used_twice() {
    let w = viewer();
    let (hash, ir, _) = store(&w, &sre_bundle(), true).await;
    // `guard` is expanded into both agents' access.
    let copies = ir.projects.values().flat_map(|p| p.agents.values());
    let uses = copies
        .flat_map(|a| a.tool_access.values())
        .flat_map(|t| t.rules.iter())
        .filter(|r| r.id.as_str() == GUARD)
        .count();
    assert_eq!(uses, 2);
    let r: GetRuleResponse = w.unary(RULE, &rule_req("", GUARD)).await.unwrap();
    assert_eq!(r.rule_id, GUARD);
    assert_eq!(
        (r.outcome.as_str(), r.reason.as_str()),
        ("deny", "delete_forbidden")
    );
    assert_eq!(r.description, "guard rule");
    assert_eq!(r.source_file, "projects/sre/rulesets/guard.yaml");
    assert_eq!(r.source_line, 5);
    assert_eq!(r.bundle_hash, hash.prefixed());
    let by_hash: GetRuleResponse = w
        .unary(RULE, &rule_req(&hash.prefixed(), GUARD))
        .await
        .unwrap();
    assert_eq!(by_hash, r);
}

#[tokio::test]
async fn get_rule_reads_an_inactive_bundle() {
    let w = viewer();
    // Active: `billing` only, which has no such rule.
    store(&w, &projects(&["billing"]), true).await;
    let (hash, _, _) = store(&w, &sre_bundle(), false).await;
    let err = w
        .unary::<GetRuleResponse>(RULE, &rule_req("", GUARD))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    let r: GetRuleResponse = w
        .unary(RULE, &rule_req(&hash.prefixed(), GUARD))
        .await
        .unwrap();
    assert_eq!(r.bundle_hash, hash.prefixed());
    assert_eq!(r.outcome, "deny");
    let unknown = BundleHash::from_bytes([9; 32]).prefixed();
    let err = w
        .unary::<GetRuleResponse>(RULE, &rule_req(&unknown, GUARD))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    let err = w
        .unary::<GetRuleResponse>(RULE, &rule_req("nope", GUARD))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn get_rule_finds_an_unreferenced_ruleset_rule() {
    let w = viewer();
    let (hash, ir, _) = store(&w, &sre_bundle(), false).await;
    let listed = ir.projects.values().flat_map(|p| p.agents.values());
    let in_ir = listed
        .flat_map(|a| a.tool_access.values())
        .any(|t| t.rules.iter().any(|r| r.id.as_str() == SPARE));
    assert!(!in_ir, "no agent lists `spare`");
    let r: GetRuleResponse = w
        .unary(RULE, &rule_req(&hash.prefixed(), SPARE))
        .await
        .unwrap();
    assert_eq!(r.rule_id, SPARE);
    assert_eq!(
        (r.outcome.as_str(), r.reason.as_str()),
        ("deny", "spare_reason")
    );
    assert_eq!(r.description, "spare rule");
    assert_eq!(r.source_file, "projects/sre/rulesets/spare.yaml");
    // The same line the IR gives a used ruleset rule declared the same way.
    assert_eq!(r.source_line, 5);
    for missing in [
        "sre/rulesets/spare#other",
        "sre/rulesets/none#spare-rule",
        "sre/agents/a1#x",
    ] {
        let err = w
            .unary::<GetRuleResponse>(RULE, &rule_req(&hash.prefixed(), missing))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::NotFound, "{missing}");
    }
}

#[tokio::test]
async fn diff_effect_follows_runtime_intents() {
    // Gate 3 round 1: giving an agent tool-server access injects its FORT_TOOL_*_URL env (a
    // static change), so the displayed effect is RECREATE, not the code table's update.
    let w = viewer();
    let base = with_ops(projects(&["sre"]), "sre");
    store(&w, &agent(base.clone(), "sre", "a1", false), true).await;
    let req = DiffBundleRequest {
        project: String::new(),
        bundle: source(&agent(base, "sre", "a1", true)),
    };
    let d: DiffBundleResponse = w.unary(DIFF, &req).await.unwrap();
    let a = &d.diff.unwrap().agents[0];
    assert_eq!(a.kind, ChangeKind::Changed as i32);
    assert_eq!(a.effect, RuntimeEffect::Recreate as i32);
}

#[tokio::test]
async fn diff_lists_agents_a_server_change_moves() {
    // Gate 3 round 5: a change to `ops` alone (its MCP body limit) moves the tool endpoints of
    // the agent using it, so the diff lists that agent with UPDATE_IN_PLACE.
    let w = viewer();
    let before = agent(with_ops(projects(&["sre"]), "sre"), "sre", "a1", true);
    store(&w, &before, true).await;
    let mut after = before;
    let ops = after.get_mut("projects/sre/tool-servers/ops.yaml").unwrap();
    ops.push_str("mcp:\n  max_body_bytes: 2048\n");
    let req = DiffBundleRequest {
        project: String::new(),
        bundle: source(&after),
    };
    let d: DiffBundleResponse = w.unary(DIFF, &req).await.unwrap();
    let diff = d.diff.unwrap();
    let a1 = diff.agents.iter().find(|a| a.name == "a1").unwrap();
    assert_eq!(a1.effect, RuntimeEffect::UpdateInPlace as i32);
}

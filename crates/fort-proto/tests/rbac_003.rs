//! RBAC-003: an RPC without a valid permission or scope fails the build (design/06 §7.2 V10),
//! and the generated `METHOD_RULES` is exactly the normative table of design/06 §2.3.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

#[path = "build_check/rules_check.rs"]
#[allow(
    dead_code,
    reason = "the tests use the check, not every field of its output"
)]
mod rules_check;

use std::path::{Path, PathBuf};

use fort_core::identity::Permission;
use fort_proto::permissions::METHOD_RULES;
use fort_proto::rules::RulePermission;
use prost_reflect::DescriptorPool;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn compile(files: &[PathBuf]) -> DescriptorPool {
    let includes = [root().join("tests/fixtures"), root().join("../../proto")];
    let mut compiler = protox::Compiler::new(includes).unwrap();
    compiler.include_imports(true).open_files(files).unwrap();
    compiler.descriptor_pool()
}

fn catalogue() -> Vec<(&'static str, bool)> {
    Permission::ALL
        .iter()
        .map(|p| (p.as_str(), p.global_only()))
        .collect()
}

fn fixture_errors(name: &str) -> Vec<String> {
    let pool = compile(&[root().join("tests/fixtures").join(name)]);
    rules_check::check(&pool, &catalogue()).unwrap_err()
}

#[test]
fn rbac_003_build_fails_without_permission() {
    // contract: RBAC-003
    let errors = fixture_errors("missing_permission.proto");
    assert_eq!(
        errors,
        ["fixture.v1.FixtureService.NoPermission: missing option (fort.v1.permission)"]
    );
}

#[test]
fn rbac_003_build_fails_on_each_invalid_rule() {
    // contract: RBAC-003
    let errors = fixture_errors("invalid_rules.proto");
    let expected = [
        ("StepUp", "`step_up` is reserved"),
        (
            "NoneOutsideHealth",
            "`none` is allowed only on SystemService.Health",
        ),
        ("UnknownPermission", "`agents:fly` is not in the catalogue"),
        ("NoScope", "missing option (fort.v1.scope)"),
        ("UnspecifiedScope", "is not a valid ScopeSource"),
        ("UnknownScopeNumber", "(99) is not a valid ScopeSource"),
        (
            "DeferredOutsideApply",
            "DEFERRED is allowed only on PolicyService.ApplyBundle and the apply step-up RPCs",
        ),
        ("FieldNotString", "is not a string field"),
        ("FieldMissing", "has no field `nope`"),
        ("FieldRepeated", "`ids` is repeated"),
        ("FieldOnGlobal", "takes no field"),
        ("ProjectWithoutField", "needs a request field"),
        (
            "AuthenticatedOutsideAllowList",
            "`authenticated` is allowed only on WhoAmI",
        ),
        (
            "GlobalOnlyAtProject",
            "`identities:manage` is global-only (RBAC-009) and cannot use scope SCOPE_SOURCE_PROJECT",
        ),
        (
            "GlobalOnlyAtAgent",
            "`system:admin` is global-only (RBAC-009) and cannot use scope SCOPE_SOURCE_AGENT",
        ),
        (
            "CataloguePermissionWithoutScope",
            "SCOPE_SOURCE_NONE iff none or authenticated",
        ),
    ];
    for (method, problem) in expected {
        let prefix = format!("fixture.v1.FixtureService.{method}: ");
        assert!(
            errors
                .iter()
                .any(|e| e.starts_with(&prefix) && e.contains(problem)),
            "{method}: {errors:#?}"
        );
    }
    // NestedPathOk (a `header.project` path through a oneof) is valid and reports nothing.
    assert_eq!(errors.len(), expected.len(), "{errors:#?}");
}

#[test]
fn rbac_009_build_fails_for_global_only_permission_at_object_scope() {
    // contract: RBAC-009
    let errors = fixture_errors("invalid_rules.proto");
    for method in ["GlobalOnlyAtProject", "GlobalOnlyAtAgent"] {
        let prefix = format!("fixture.v1.FixtureService.{method}: ");
        assert!(
            errors
                .iter()
                .any(|e| e.starts_with(&prefix) && e.contains("is global-only (RBAC-009)")),
            "{method}: {errors:#?}"
        );
    }
    // Every global-only RPC of fort.v1 uses a source a project-scoped binding cannot satisfy.
    for rule in METHOD_RULES {
        let RulePermission::Perm(p) = rule.permission else {
            continue;
        };
        let source = rule.scope.source.as_str_name();
        let allowed = [
            "SCOPE_SOURCE_GLOBAL",
            "SCOPE_SOURCE_LIST",
            "SCOPE_SOURCE_BINDING",
            "SCOPE_SOURCE_ROLE_BINDING_ID",
        ];
        assert!(
            !p.global_only() || allowed.contains(&source),
            "{}: {source}",
            rule.path
        );
    }
}

#[test]
fn rbac_003_build_fails_when_scopeless_permission_has_scope() {
    // contract: RBAC-003
    let errors = fixture_errors("scopeless_with_scope.proto");
    assert_eq!(errors.len(), 1, "{errors:#?}");
    assert!(errors[0].starts_with(
        "fort.v1.SystemService.Health: permission `none` cannot use scope SCOPE_SOURCE_GLOBAL"
    ));
}

#[test]
fn rbac_003_render_fails_for_unknown_permission() {
    // contract: RBAC-003
    let rule = rules_check::Rule {
        path: "/fort.v1.X/Y".to_owned(),
        permission: "agents:fly".to_owned(),
        source: "SCOPE_SOURCE_GLOBAL".to_owned(),
        field: String::new(),
        request_type: "fort.v1.YRequest".to_owned(),
        client_streaming: false,
    };
    assert!(rules_check::render(&[rule], &[]).is_err());
}

#[test]
fn rbac_003_generated_table_is_the_check_output() {
    // contract: RBAC-003
    let dir = root().join("../../proto/fort/v1");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "proto"))
        .collect();
    files.sort();
    let rules = rules_check::check(&compile(&files), &catalogue()).unwrap();
    let variants: Vec<(&str, String)> = Permission::ALL
        .iter()
        .map(|p| (p.as_str(), format!("{p:?}")))
        .collect();
    let rendered = rules_check::render(&rules, &variants).unwrap();
    assert_eq!(
        rendered,
        std::fs::read_to_string(root().join("src/permissions.rs")).unwrap()
    );
    assert_eq!(rules.len(), METHOD_RULES.len());
}

/// `(path, permission, scope source, field)` rows of the design/06 §2.3 table.
fn design_table() -> Vec<(String, String, String, String)> {
    let doc = std::fs::read_to_string(
        root().join("../../docs/design/06-control-plane-api-and-reconciler.md"),
    )
    .unwrap();
    let start = doc.find("### 2.3 Services, RPCs and permissions").unwrap();
    let end = doc[start..].find("### 2.4").unwrap() + start;
    let mut service = "";
    let mut rows = Vec::new();
    for line in doc[start..end].lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let Some(first) = cells.get(1) else { continue };
        if let Some(name) = first.strip_prefix("**") {
            service = name.split("**").next().unwrap();
        } else if first.starts_with('`') {
            let rpc = backticked(first).unwrap();
            let permission = backticked(cells[3]).unwrap();
            let scope = cells[4];
            let source: String = scope
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || *c == '_')
                .collect();
            let field = scope[source.len()..]
                .strip_prefix(':')
                .and_then(backticked)
                .unwrap_or_default();
            rows.push((
                format!("/fort.v1.{service}/{rpc}"),
                permission,
                format!("SCOPE_SOURCE_{source}"),
                field,
            ));
        }
    }
    rows.sort();
    rows
}

/// The first `` `…` `` span in `text`.
fn backticked(text: &str) -> Option<String> {
    let rest = text.split_once('`')?.1;
    Some(rest.split_once('`')?.0.to_owned())
}

#[test]
fn rbac_003_method_rules_match_design_table() {
    // contract: RBAC-003
    let mut generated: Vec<(String, String, String, String)> = METHOD_RULES
        .iter()
        .map(|r| {
            let permission = match r.permission {
                RulePermission::None => "none",
                RulePermission::Authenticated => "authenticated",
                RulePermission::StepUp => "step_up",
                RulePermission::Perm(p) => p.as_str(),
            };
            (
                r.path.to_owned(),
                permission.to_owned(),
                r.scope.source.as_str_name().to_owned(),
                r.scope.field.to_owned(),
            )
        })
        .collect();
    generated.sort();
    let table = design_table();
    assert_eq!(table.len(), 70, "design/06 §2.3 lists 70 RPCs");
    assert_eq!(generated, table);
    assert!(
        METHOD_RULES
            .iter()
            .all(|r| r.permission != RulePermission::StepUp),
        "step_up is reserved"
    );
}

#[test]
fn rbac_003_apply_step_up_rpcs_deferred_scope() {
    // contract: RBAC-003, RBAC-005
    // `DEFERRED` is declared by exactly ApplyBundle and the three apply step-up RPCs; each is
    // `policy:apply`, and no RPC declares `step_up`.
    let mut deferred: Vec<&str> = METHOD_RULES
        .iter()
        .filter(|r| r.scope.source.as_str_name() == "SCOPE_SOURCE_DEFERRED")
        .map(|r| r.path)
        .collect();
    deferred.sort_unstable();
    assert_eq!(
        deferred,
        [
            "/fort.v1.PolicyService/ApplyBundle",
            "/fort.v1.PolicyService/BeginApplyStepUp",
            "/fort.v1.PolicyService/CancelApplyStepUp",
            "/fort.v1.PolicyService/GetApplyStepUp",
        ]
    );
    for r in METHOD_RULES
        .iter()
        .filter(|r| r.scope.source.as_str_name() == "SCOPE_SOURCE_DEFERRED")
    {
        assert_eq!(
            r.permission,
            RulePermission::Perm(Permission::PolicyApply),
            "{}",
            r.path
        );
    }
    assert!(
        METHOD_RULES
            .iter()
            .all(|r| r.permission != RulePermission::StepUp)
    );
    // And the build check still refuses it anywhere else (the fixture's `DeferredOutsideApply`).
    let errors = fixture_errors("invalid_rules.proto");
    assert!(errors.iter().any(|e| e.contains("DeferredOutsideApply")
        && e.contains("allowed only on PolicyService.ApplyBundle and the apply step-up RPCs")));
}

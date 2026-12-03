use std::collections::BTreeMap;
use std::sync::Arc;

use fort_core::BundleHash;
use fort_core::policy_ir::{AgentKey, CompilerVersion, IR_VERSION, IrHash, PolicyIr};

use super::*;

fn ir(hash: u8) -> PolicyIr {
    PolicyIr {
        ir_version: IR_VERSION,
        source_schema_version: 1,
        compiler_version: CompilerVersion::new("fort-warden-policy@0.0.0").unwrap(),
        bundle_hash: BundleHash::from_bytes([hash; 32]),
        ir_hash: IrHash::from_bytes([hash; 32]),
        projects: BTreeMap::new(),
    }
}

fn env() -> CompileEnv {
    CompileEnv {
        engine: Arc::new(ReferenceEngine),
        provider_hosts: Vec::new(),
        provider_env_names: std::collections::BTreeSet::default(),
        server: None,
        allow_reserved_projects: false,
    }
}

#[test]
fn arc_002_policy_does_not_depend_on_cedar() {
    // contract: ARC-002 (the compiler reaches Cedar only through `CompileEnv.engine`, R78)
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let code = manifest
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'));
    for line in code {
        assert!(
            !line.contains("cedar"),
            "fort-warden-policy must not depend on Cedar: {line}"
        );
    }
}

#[test]
fn compiler_rejects_an_empty_bundle_with_an_injected_engine() {
    let source = BundleSource::Tar(Vec::new());
    let errors = compile(&source, &env()).unwrap_err();
    assert!(!errors.is_empty());
    assert!(errors.iter().all(|e| e.severity == Severity::Error));
    assert_eq!(validate(&source, &env()), errors);
    assert!(bundle_hash(&source).is_err());
}

#[test]
fn reference_engine_fails_closed() {
    let engine = ReferenceEngine;
    assert!(engine.load(&ir(1)).is_ok());
    let p = LoadedPolicy::new(
        engine.id(),
        BundleHash::from_bytes([1; 32]),
        IrHash::from_bytes([1; 32]),
        1,
        Arc::new(()),
    );
    let key = AgentKey {
        project: "p".parse().unwrap(),
        agent: "a".parse().unwrap(),
    };
    let server = "s".parse().unwrap();
    let ctx = ToolCallContext {
        agent: &key,
        server: &server,
        tool: "t",
        arguments: None,
        caller_chain: &[],
    };
    let foreign_state = VerdictOutcome::Error {
        failure: EngineFailure::Internal,
    };
    assert_eq!(engine.decide_tool_call(&p, &ctx).outcome, foreign_state);
    let failed = VerdictOutcome::Error {
        failure: EngineFailure::Unsupported,
    };
    assert_eq!(
        engine
            .decide_model_call(&p, &ModelCallContext::default())
            .outcome,
        failed
    );
    assert!(engine.id().as_str().starts_with("reference@"));
    assert!(engine.export(&p).files.is_empty());
    let authz = LoadedAuthz::new(engine.id(), 0, Arc::new(()));
    let req = AuthzRequest {
        principal: authz_ir::AuthzPrincipal::BreakGlass,
        permission: fort_core::identity::Permission::ALL[0],
        resource: authz_ir::AuthzResource::System,
    };
    let verdict = engine.authorize(&authz, &req);
    assert!(!verdict.allowed && !verdict.is_allowed());
    let forged = AuthzVerdict {
        allowed: true,
        ..verdict
    };
    assert!(!forged.is_allowed(), "an engine error never allows");
    assert_eq!(verdict.error, Some(EngineFailure::Unsupported));
}

#[test]
fn diff_reports_an_unexplained_semantic_change_as_widening() {
    let same = diff(&ir(1), &ir(1));
    assert!(!same.semantic_change && same.changes.is_empty() && same.widenings == 0);
    let changed = diff(&ir(1), &ir(2));
    assert!(changed.semantic_change);
    assert_eq!(changed.widenings, 1);
    assert_eq!(changed.changes[0].class, diff::ChangeClass::Widening);
    assert_eq!(changed.changes[0].code.to_string(), "D190");
}

#[test]
fn diag_codes_display_with_the_pol_prefix() {
    assert_eq!(DiagCode::E0601.to_string(), "POL-E0601");
    assert_eq!(DiagCode::ALL.len(), 53);
    assert!(DiagCode::ALL.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn diagnostics_sort_dedup_and_cap() {
    let d = |file: Option<&str>, line: u32, code: DiagCode| Diagnostic {
        file: file.map(|f| fort_core::policy_ir::RepoPath::new(f).unwrap()),
        line,
        ..Diagnostic::bundle_error(code, "m", DiagOrigin::Local)
    };
    let out = diag::finish(vec![
        d(Some("b.yaml"), 1, DiagCode::E0101),
        d(Some("a.yaml"), 2, DiagCode::E0102),
        d(Some("a.yaml"), 2, DiagCode::E0102),
        d(None, 0, DiagCode::E0106),
    ]);
    let got: Vec<_> = out
        .iter()
        .map(|x| (x.file.clone().map(|f| f.as_str().to_owned()), x.code))
        .collect();
    assert_eq!(
        got,
        [
            (None, DiagCode::E0106),
            (Some("a.yaml".to_owned()), DiagCode::E0102),
            (Some("b.yaml".to_owned()), DiagCode::E0101),
        ]
    );
    let many: Vec<_> = (1..=250)
        .map(|i| d(Some("a.yaml"), i, DiagCode::E0101))
        .collect();
    let capped = diag::finish(many);
    assert_eq!(capped.len(), diag::MAX_ERRORS + 1);
    assert_eq!(capped[0].code, DiagCode::E0001);
    assert_eq!(capped[diag::MAX_ERRORS].line, 200);
}

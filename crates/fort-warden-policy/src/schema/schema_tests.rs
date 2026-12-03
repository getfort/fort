//! Fixture tests of the schema documents (design/01 §7.1–§7.2). Each fixture in
//! `tests/vectors/schema/<dir>/` is one YAML document whose first two comment lines give the
//! repo path it is shaped as and the diagnostic codes it must produce; the rendered
//! diagnostics of each directory are one `insta` snapshot, so every span is reviewed.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use fort_core::policy_ir::{
    Decimal4, Number, Outcome, PredicateOp, Quantifier, RepoPath, StepUpRequirement,
};

use super::common::DocKind;
use super::reserved::{self, Place};
use super::{Document, document, load};
use crate::diag::{self, DiagCode, Diagnostic, Severity};
use crate::source::hash::canonical_bundle;
use crate::source::layout::{BundleFile, BundleSource};
use crate::yaml;

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/schema")
}

struct Fixture {
    name: String,
    file: RepoPath,
    expect: Vec<String>,
    text: String,
}

fn fixtures(dir: &str) -> Vec<Fixture> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(vectors().join(dir))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "yaml"))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(&p).unwrap();
            let mut lines = text.lines();
            let file = lines.next().unwrap().strip_prefix("# file: ").unwrap();
            let expect = lines.next().unwrap().strip_prefix("# expect:").unwrap();
            Fixture {
                name: p.file_stem().unwrap().to_string_lossy().into_owned(),
                file: RepoPath::new(file).unwrap(),
                expect: expect.split_whitespace().map(str::to_owned).collect(),
                text,
            }
        })
        .collect()
}

/// Parses and shapes one fixture; every diagnostic, sorted.
fn shape(fx: &Fixture) -> Vec<Diagnostic> {
    let diags = match yaml::parse(&fx.file, &fx.text) {
        Ok(value) => document(&fx.file, &fx.text, &value).1,
        Err(diags) => diags,
    };
    diag::finish(diags)
}

/// A diagnostic as the CLI would show it, with the source line and carets under the span.
fn render(d: &Diagnostic, text: &str) -> String {
    const WIDTH: usize = 100;
    let severity = match d.severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
    };
    let file = d.file.as_ref().map_or("<bundle>", RepoPath::as_str);
    let contract = d.contract.map(|c| format!(" ({c})")).unwrap_or_default();
    let mut out = format!(
        "{severity}[{}] {file}:{}:{}-{}:{}: {}{contract}\n",
        d.code, d.line, d.column, d.end_line, d.end_column, d.message
    );
    let Some(src) = text.lines().nth((d.line as usize).saturating_sub(1)) else {
        return out;
    };
    let shown: String = src.chars().take(WIDTH).collect();
    let more = if src.chars().count() > WIDTH {
        "…"
    } else {
        ""
    };
    let start = (d.column as usize).saturating_sub(1).min(WIDTH);
    let end = if d.end_line == d.line {
        d.end_column as usize - 1
    } else {
        src.chars().count()
    };
    let carets = end.min(WIDTH).saturating_sub(start).max(1);
    writeln!(out, "{:>4} | {shown}{more}", d.line).unwrap();
    writeln!(out, "     | {}{}", " ".repeat(start), "^".repeat(carets)).unwrap();
    out
}

/// Checks every fixture of `dir` against its expected codes and returns the rendered report.
fn run(dir: &str) -> (String, Vec<(Fixture, Vec<Diagnostic>)>) {
    let mut report = String::new();
    let mut all = Vec::new();
    for fx in fixtures(dir) {
        let diags = shape(&fx);
        let mut got: Vec<String> = diags.iter().map(|d| d.code.as_str().to_owned()).collect();
        let mut want = fx.expect.clone();
        got.sort();
        want.sort();
        assert_eq!(got, want, "fixture {dir}/{}: {diags:#?}", fx.name);
        writeln!(report, "== {}", fx.name).unwrap();
        for d in &diags {
            report.push_str(&render(d, &fx.text));
        }
        all.push((fx, diags));
    }
    (report, all)
}

fn snapshot(name: &str, report: &str) {
    insta::with_settings!({
        snapshot_path => "../../tests/vectors/schema/snapshots",
        prepend_module_to_snapshot => false,
    }, {
        insta::assert_snapshot!(name, report);
    });
}

#[test]
fn pol_002_unknown_field_at_every_level() {
    // contract: POL-002 (T-POL-002-*: one unknown key at each level of each document kind)
    let (report, all) = run("pol-002");
    assert!(all.len() >= 25, "T-POL-002 needs at least 25 fixtures");
    for (fx, diags) in &all {
        for d in diags {
            assert_eq!(
                (d.code, d.contract),
                (DiagCode::E0201, Some("POL-002")),
                "{}",
                fx.name
            );
            // The span is exactly the key: its text is the unknown key's name.
            let line = fx.text.lines().nth(d.line as usize - 1).unwrap();
            let key: String = line
                .chars()
                .skip(d.column as usize - 1)
                .take((d.end_column - d.column) as usize)
                .collect();
            assert_eq!(d.message, format!("unknown field `{key}`"), "{}", fx.name);
        }
    }
    let kinds: Vec<&str> = all.iter().map(|(fx, _)| fx.file.as_str()).collect();
    for path in [
        "fort.yaml",
        "project.yaml",
        "/agents/",
        "/tool-servers/",
        "/rulesets/",
    ] {
        assert!(
            kinds.iter().any(|k| k.contains(path)),
            "no POL-002 fixture for {path}"
        );
    }
    snapshot("pol_002", &report);
}

#[test]
fn pol_003_image_by_digest_command_and_binaries() {
    // contract: POL-003 (T-POL-003-a: tag-only image E0204, empty binaries E0202, missing
    // command E0202)
    let (report, _) = run("pol-003");
    snapshot("pol_003", &report);
}

#[test]
fn pol_011_roles_and_bindings_rejected() {
    // contract: POL-011 (T-POL-011-a: `roles:` in an agent, `bindings:` at the root, E0702)
    let (report, all) = run("pol-011");
    for (_, diags) in &all {
        assert!(diags.iter().all(|d| d.contract == Some("POL-011")));
    }
    for key in reserved_keys(POL_011) {
        let r = reserved::check(key, DocKind::Agent, Place::Mapping).unwrap();
        assert_eq!((r.code, r.contract), (DiagCode::E0702, "POL-011"), "{key}");
    }
    snapshot("pol_011", &report);
}

#[test]
fn pol_012_reserved_v0_keys_rejected() {
    // contract: POL-012 (T-POL-012-a: limits, signals, models at root, project, agent, rule and
    // ask; quorum at root, project, agent and rule; E0701 each. T-POL-012-b: `ask.quorum`)
    let (report, all) = run("pol-012");
    for (_, diags) in &all {
        for d in diags {
            assert_eq!((d.code, d.contract), (DiagCode::E0701, Some("POL-012")));
            assert!(
                d.message
                    .contains("is not yet supported in schema_version 1")
                    || d.message.contains("is valid only inside `ask:`"),
                "{}",
                d.message
            );
        }
    }
    snapshot("pol_012", &report);
}

/// The diagnostics of one ruleset document with `ask` as its single ask rule's options.
fn ask_rule(ask: &str) -> (Option<Document>, Vec<Diagnostic>) {
    let file = RepoPath::new("projects/p/rulesets/r.yaml").unwrap();
    let text = format!(
        "kind: Ruleset\nname: r\nserver: s\nrules:\n  - id: r1\n    tools: [t]\n    \
         outcome: ask\n    reason: needs_review\n    ask: {ask}\n"
    );
    let value = yaml::parse(&file, &text).unwrap();
    document(&file, &text, &value)
}

#[test]
fn pol_012_quorum_only_in_ask() {
    // contract: POL-012 (T-POL-012-b: `quorum` is valid only as `ask.quorum`, 1..=5)
    for kind in [
        DocKind::Bundle,
        DocKind::Project,
        DocKind::Agent,
        DocKind::ToolServer,
        DocKind::Ruleset,
    ] {
        let r = reserved::check("quorum", kind, Place::Mapping).unwrap();
        assert_eq!((r.code, r.contract), (DiagCode::E0701, "POL-012"));
        assert!(r.message("quorum").contains("`ask: { quorum: 2 }`"));
        assert_eq!(reserved::check("quorum", kind, Place::Ask), None);
    }
    // The other POL-012 keys stay reserved inside `ask:` too.
    assert!(reserved::check("limits", DocKind::Ruleset, Place::Ask).is_some());
    let (doc, diags) = ask_rule("{ quorum: 1 }");
    assert!(diags.is_empty(), "{diags:#?}");
    let Some(Document::Ruleset(r)) = doc else {
        panic!("not a ruleset")
    };
    let ask = r.rules[0].ask.as_ref().unwrap();
    assert_eq!(ask.required_approvals, 1);
    // Enforced by the approvals book since M23c, so 2..=5 compile.
    for q in 2..=5 {
        let (doc, diags) = ask_rule(&format!("{{ quorum: {q} }}"));
        assert!(diags.is_empty(), "{q}: {diags:#?}");
        let Some(Document::Ruleset(r)) = doc else {
            panic!("not a ruleset")
        };
        assert_eq!(r.rules[0].ask.as_ref().unwrap().required_approvals, q);
    }
    let (doc, _) = ask_rule("{ expiry: 30m }");
    let Some(Document::Ruleset(r)) = doc else {
        panic!("not a ruleset")
    };
    assert_eq!(r.rules[0].ask.as_ref().unwrap().required_approvals, 1);
    for bad in [
        "{ quorum: 0 }",
        "{ quorum: 6 }",
        "{ quorum: \"2\" }",
        "{ quorum: 1.5 }",
    ] {
        let (_, diags) = ask_rule(bad);
        let codes: Vec<DiagCode> = diags.iter().map(|d| d.code).collect();
        assert_eq!(codes, [DiagCode::E0506], "{bad}");
    }
}

#[test]
fn pol_020_additional_reserved_keys_rejected() {
    // contract: POL-020 (T-POL-020-a: each key at its level, E0701 "not yet supported")
    let (report, all) = run("pol-020");
    for (_, diags) in &all {
        for d in diags {
            assert_eq!((d.code, d.contract), (DiagCode::E0701, Some("POL-020")));
            assert!(
                d.message
                    .contains("is not yet supported in schema_version 1")
            );
        }
    }
    snapshot("pol_020", &report);
}

/// The key lists of CONTRACTS.md, so a key dropped from the table fails here.
const POL_011: &str =
    "roles role_bindings bindings permissions principals users groups service_accounts approvers";
const POL_012: &str = "limits signals models quorum";
const POL_020: &str = "exposes calls peer peers filesystem process commands gpu mask masking fingerprint taint parent budget";

fn reserved_keys(list: &str) -> impl Iterator<Item = &str> {
    list.split_whitespace()
}

#[test]
fn pol_020_every_contract_key_is_reserved_where_the_contract_says() {
    // contract: POL-020, POL-012 (R28: `exposes`, `calls`, `parent` among them)
    for kind in [
        DocKind::Bundle,
        DocKind::Project,
        DocKind::Agent,
        DocKind::ToolServer,
        DocKind::Ruleset,
    ] {
        for key in reserved_keys(POL_012) {
            let r = reserved::check(key, kind, Place::Mapping).unwrap();
            assert_eq!((r.code, r.contract), (DiagCode::E0701, "POL-012"));
        }
        for key in reserved_keys(POL_020) {
            let r = reserved::check(key, kind, Place::Mapping).unwrap();
            assert_eq!((r.code, r.contract), (DiagCode::E0701, "POL-020"));
        }
    }
    // Agent `pids`, tool-server `egress`, credential `as` are reserved there only.
    let at = |key, kind, place| reserved::check(key, kind, place).map(|r| r.contract);
    assert_eq!(at("pids", DocKind::Agent, Place::Mapping), Some("POL-020"));
    assert_eq!(at("pids", DocKind::ToolServer, Place::Mapping), None);
    assert_eq!(
        at("egress", DocKind::ToolServer, Place::Mapping),
        Some("POL-020")
    );
    assert_eq!(at("egress", DocKind::Agent, Place::Mapping), None);
    assert_eq!(
        at("as", DocKind::ToolServer, Place::Credential),
        Some("POL-020")
    );
    assert_eq!(at("as", DocKind::ToolServer, Place::Mapping), None);
}

#[test]
fn schema_shape_fixtures() {
    let (report, _) = run("shape");
    snapshot("shape", &report);
}

fn example(name: &str) -> Vec<BundleFile> {
    let dir = vectors().join("examples").join(name);
    canonical_bundle(&BundleSource::Dir(dir)).unwrap().files
}

#[test]
fn worked_examples_parse_with_zero_diagnostics() {
    for name in ["a", "b"] {
        let shaped = load(&example(name)).unwrap_or_else(|d| panic!("example {name}: {d:#?}"));
        assert!(
            shaped.warnings.is_empty(),
            "example {name}: {:#?}",
            shaped.warnings
        );
    }
}

#[test]
fn worked_example_a_fills_defaults() {
    let bundle = load(&example("a")).unwrap().bundle;
    assert_eq!(bundle.root.doc.schema_version, 1);
    let sre = &bundle.projects["sre"];
    let guard = &sre.rulesets["ops-guardrails"].doc;
    assert!(guard.applies_to_all);
    let read = &sre.rulesets["ops-read"].doc;
    assert!(!read.applies_to_all);
    let agent = &sre.agents["sre-agent"].doc;
    let rules = &agent.tool_access[0].rules;
    let change = rules[0].ask.as_ref().unwrap();
    assert_eq!(change.expiry.as_secs(), 30 * 60);
    assert!(change.allow_run_grant);
    // Defaults: 15 minutes, no run grant, step-up `any` (O3).
    let scale = rules[1].ask.as_ref().unwrap();
    assert_eq!(scale.expiry.as_secs(), 15 * 60);
    assert!(!scale.allow_run_grant);
    assert_eq!(scale.step_up, StepUpRequirement::Any);
    assert_eq!(rules[1].outcome, Outcome::Ask);
    let ops = &sre.tool_servers["ops"].doc;
    assert_eq!((ops.listen_port, ops.listen_path.as_str()), (8080, "/mcp"));
    assert_eq!(ops.run_as, Some((10_001, 10_001)));
    assert_eq!(ops.tools.len(), 9);
    assert_eq!(ops.resources.cpus_milli, 500);
}

#[test]
fn worked_example_b_fills_each_from_the_outcome() {
    let bundle = load(&example("b")).unwrap().bundle;
    let support = &bundle.projects["support"];
    let agent = &support.agents["support-triage"].doc;
    let rules = &agent.tool_access[0].rules;
    let triage = rules
        .iter()
        .find(|r| r.id.value == "triage-priority")
        .unwrap();
    // `$.tags[*]` in an allow rule: `each` defaults to `all`; the other path has none.
    assert_eq!(triage.when[0].each, None);
    assert_eq!(triage.when[1].each, Some(Quantifier::All));
    assert_eq!(agent.resources.cpus_milli, 500);
}

#[test]
fn every_document_kind_is_located_by_its_directory() {
    let cases = [
        ("fort.yaml", Some(DocKind::Bundle)),
        ("projects/p/project.yaml", Some(DocKind::Project)),
        ("projects/p/agents/a.yaml", Some(DocKind::Agent)),
        ("projects/p/tool-servers/s.yaml", Some(DocKind::ToolServer)),
        ("projects/p/rulesets/r.yaml", Some(DocKind::Ruleset)),
        ("projects/p/other/x.yaml", None),
        ("projects/p/agents/nested/a.yaml", None),
    ];
    for (path, kind) in cases {
        assert_eq!(super::locate(path).map(|l| l.0), kind, "{path}");
    }
    let file = RepoPath::new("projects/p/other/x.yaml").unwrap();
    let value = yaml::parse(&file, "kind: Agent\n").unwrap();
    let (doc, diags) = document(&file, "kind: Agent\n", &value);
    assert!(doc.is_none());
    assert_eq!(diags[0].code, DiagCode::E0301);
}

#[test]
fn load_fails_closed_without_root_or_project_file() {
    let file = |path: &str, content: &str| BundleFile {
        path: RepoPath::new(path).unwrap(),
        content: content.to_owned(),
    };
    let agent = format!(
        "kind: Agent\nname: a\nimage: ghcr.io/acme/a@sha256:{}\ncommand: [/a]\nbinaries: [/a]\n",
        "1".repeat(64)
    );
    let codes = |files: &[BundleFile]| -> Vec<DiagCode> {
        load(files).unwrap_err().iter().map(|d| d.code).collect()
    };
    let only_agent = [
        file("fort.yaml", "kind: Bundle\nschema_version: 1\n"),
        file("projects/p/agents/a.yaml", &agent),
    ];
    assert_eq!(codes(&only_agent), [DiagCode::E0303]);
    assert_eq!(
        codes(&[file("projects/p/project.yaml", "kind: Project\nname: p\n")]),
        [DiagCode::E0303]
    );
    // A YAML error and a shape error are both reported.
    let both = [
        file("fort.yaml", "kind: Bundle\nschema_version: 1\nx: 1\n"),
        file("projects/p/project.yaml", "kind: [\n"),
    ];
    let mut got = codes(&both);
    got.sort();
    assert_eq!(got, [DiagCode::E0101, DiagCode::E0201]);
    let ok = [
        file("fort.yaml", "kind: Bundle\nschema_version: 1\n"),
        file("projects/p/project.yaml", "kind: Project\nname: p\n"),
        file("projects/p/agents/a.yaml", &agent),
    ];
    let shaped = load(&ok).unwrap();
    let project = &shaped.bundle.projects["p"];
    assert!(matches!(
        document(
            &ok[2].path,
            &agent,
            &yaml::parse(&ok[2].path, &agent).unwrap()
        )
        .0,
        Some(Document::Agent(_))
    ));
    assert_eq!(project.agents.len(), 1);
}

/// An agent with `rules × 32` decimal predicates, block style or as one flow line.
fn decimal_heavy_agent(rules: usize, flow: bool) -> String {
    let head = format!(
        "kind: Agent\nname: a\nimage: ghcr.io/acme/a@sha256:{}\ncommand: [/a]\nbinaries: [/a]\n",
        "1".repeat(64)
    );
    let preds = vec!["{ arg: $.x, gt: 1.5 }"; 32];
    let rule = |i: usize| {
        format!(
            "{{ id: r{i}, tools: [t], outcome: allow, when: [{}] }}",
            preds.join(", ")
        )
    };
    let rules: Vec<String> = (0..rules).map(rule).collect();
    if flow {
        format!(
            "{head}tool_access: [{{ server: s, rules: [{}] }}]\n",
            rules.join(", ")
        )
    } else {
        let lines: Vec<String> = rules.iter().map(|r| format!("      - {r}\n")).collect();
        format!(
            "{head}tool_access:\n  - server: s\n    rules:\n{}",
            lines.concat()
        )
    }
}

#[test]
fn pol_021_decimal_operands_shape_in_linear_time() {
    // contract: POL-021 (the size limits bound the work: a near-limit file shapes within
    // design/01 §3.1's budget). Each decimal is read back from its source text; a per-literal
    // rescan of the file made this quadratic.
    for flow in [false, true] {
        let text = decimal_heavy_agent(256, flow);
        assert!(
            text.len() > 192 << 10 && text.len() <= 256 << 10,
            "{}",
            text.len()
        );
        let file = RepoPath::new("projects/p/agents/a.yaml").unwrap();
        let value = yaml::parse(&file, &text).unwrap();
        let started = std::time::Instant::now();
        let (doc, diags) = document(&file, &text, &value);
        let elapsed = started.elapsed();
        assert!(diags.is_empty(), "{diags:#?}");
        let Some(Document::Agent(agent)) = doc else {
            panic!("not an agent")
        };
        let rules = &agent.tool_access[0].rules;
        assert_eq!(rules.len() * rules[0].when.len(), 256 * 32);
        let last = &rules[255].when[31].op;
        assert_eq!(*last, PredicateOp::Gt(Number::Dec(Decimal4(15_000))));
        assert!(elapsed.as_secs_f64() < 2.0, "flow={flow}: {elapsed:?}");
    }
}

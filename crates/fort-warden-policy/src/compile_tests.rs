//! The compile pipeline end to end over worked example A (design/01 §2.5), and the contract
//! tests that need a whole bundle. `source` copies the example to a scratch directory with text
//! edits applied; the security cases (`checks/security_tests.rs`) use it too.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use fort_core::EngineId;
use fort_core::policy_ir::{PolicyIr, ProviderName};
use fort_core::provider::ProviderKind;
use fort_core::toolhost::{BackendHost, ForbiddenDestinations, HostOrNet};
use serde::Deserialize;

use crate::compile::{CompileEnv, ServerCompileEnv, compile};
use crate::diag::{DiagCode, Diagnostic, Severity};
use crate::engine::{
    EngineArtifacts, LoadedAuthz, LoadedPolicy, ModelCallContext, PolicyEngine, PolicyError,
    ToolCallContext, Verdict,
};
use crate::eval::ReferenceEngine;
use crate::source::layout::BundleSource;
use crate::{AuthzIr, AuthzRequest, AuthzVerdict};

/// One text edit of the example: replace the one occurrence of `find`, or write `content`, or
/// remove the file.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Edit {
    pub(crate) file: String,
    #[serde(default)]
    pub(crate) find: Option<String>,
    #[serde(default)]
    pub(crate) replace: Option<String>,
    #[serde(default)]
    pub(crate) content: Option<String>,
    #[serde(default)]
    pub(crate) remove: bool,
}

pub(crate) const AGENT: &str = "projects/sre/agents/sre-agent.yaml";

pub(crate) fn replace(file: &str, find: &str, replace: &str) -> Edit {
    Edit {
        file: file.into(),
        find: Some(find.into()),
        replace: Some(replace.into()),
        ..Edit::default()
    }
}

pub(crate) fn write(file: &str, content: &str) -> Edit {
    Edit {
        file: file.into(),
        content: Some(content.into()),
        ..Edit::default()
    }
}

/// Appends egress entries after the example's `pagerduty` entry.
pub(crate) fn add_egress(yaml: &str) -> Edit {
    let anchor = "    access: read-only\n";
    replace(AGENT, anchor, &format!("{anchor}{yaml}"))
}

fn example_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/schema/examples/a")
}

/// Every file of example A: repo path → content.
pub(crate) fn example_files() -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned();
                out.insert(rel, std::fs::read_to_string(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(&example_dir(), &example_dir(), &mut out);
    out
}

/// A scratch bundle directory, removed on drop.
pub(crate) struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Writes `files` to a scratch directory.
pub(crate) fn source_of(files: &BTreeMap<String, String>) -> (Scratch, BundleSource) {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fort-m02c-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for (path, content) in files {
        let file = dir.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, content).unwrap();
    }
    (Scratch(dir.clone()), BundleSource::Dir(dir))
}

/// Example A with `edits` applied.
pub(crate) fn source(edits: &[Edit]) -> (Scratch, BundleSource) {
    let mut files = example_files();
    for e in edits {
        if e.remove {
            assert!(files.remove(&e.file).is_some(), "no file {}", e.file);
        } else if let Some(content) = &e.content {
            files.insert(e.file.clone(), content.clone());
        } else {
            let (find, to) = (e.find.as_deref().unwrap(), e.replace.as_deref().unwrap());
            let text = files
                .get_mut(&e.file)
                .unwrap_or_else(|| panic!("no file {}", e.file));
            assert_eq!(text.matches(find).count(), 1, "`{find}` in {}", e.file);
            *text = text.replace(find, to);
        }
    }
    source_of(&files)
}

/// The local inputs: two shipped provider profiles, no server.
pub(crate) fn local_env() -> CompileEnv {
    CompileEnv {
        engine: Arc::new(ReferenceEngine),
        provider_hosts: vec![
            (
                ProviderKind::Anthropic,
                "api.anthropic.com".parse().unwrap(),
            ),
            (ProviderKind::Openai, "api.openai.com".parse().unwrap()),
        ],
        provider_env_names: ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"]
            .iter()
            .map(|n| n.parse().unwrap())
            .collect(),
        server: None,
        allow_reserved_projects: false,
    }
}

/// Server inputs where example A compiles: `anthropic` registered, both secrets stored, the
/// tools subnet and docker0 forbidden.
pub(crate) fn server_env() -> ServerCompileEnv {
    let anthropic = vec![HostOrNet::Host("api.anthropic.com".parse().unwrap())];
    let providers = BTreeMap::from([("anthropic".parse().unwrap(), anthropic)]);
    let anthropic_env = BTreeMap::from([(
        "anthropic".parse().unwrap(),
        BTreeSet::from(["ANTHROPIC_API_KEY".parse().unwrap()]),
    )]);
    let secrets: BTreeSet<_> = ["prod-kube-token", "grafana-token"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let implicit = ["172.30.0.0/24", "172.17.0.1/32"]
        .iter()
        .map(|n| BackendHost::Cidr {
            net: n.parse().unwrap(),
            ports: None,
        })
        .collect();
    ServerCompileEnv {
        registered_providers: BTreeMap::from([("sre".parse().unwrap(), providers)]),
        registered_provider_env: BTreeMap::from([("sre".parse().unwrap(), anthropic_env)]),
        tool_secrets: BTreeMap::from([("sre".parse().unwrap(), secrets)]),
        forbidden: ForbiddenDestinations {
            tool_backends: Vec::new(),
            implicit,
        },
        dns: None,
    }
}

pub(crate) fn with_server(server: ServerCompileEnv) -> CompileEnv {
    CompileEnv {
        server: Some(server),
        ..local_env()
    }
}

/// `(code, file, line, column)` of each diagnostic of `severity`.
pub(crate) fn found(diags: &[Diagnostic], severity: Severity) -> Vec<(String, String, u32, u32)> {
    diags
        .iter()
        .filter(|d| d.severity == severity)
        .map(|d| {
            let file = d.file.as_ref().map_or("", |f| f.as_str()).to_owned();
            (d.code.as_str().to_owned(), file, d.line, d.column)
        })
        .collect()
}

pub(crate) fn errors(edits: &[Edit], env: &CompileEnv) -> Vec<(String, String, u32, u32)> {
    let (_dir, src) = source(edits);
    found(&compile(&src, env).unwrap_err(), Severity::Error)
}

/// The IR as JSON without what the expected vector cannot know: hashes, the compiler version
/// and source positions.
fn comparable(ir: &PolicyIr) -> serde_json::Value {
    fn strip(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Object(m) => {
                m.remove("source");
                m.values_mut().for_each(strip);
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(strip),
            _ => {}
        }
    }
    let mut v = serde_json::to_value(ir).unwrap();
    for k in ["bundle_hash", "ir_hash", "compiler_version"] {
        v.as_object_mut().unwrap().remove(k);
    }
    strip(&mut v);
    v
}

fn compiled(edits: &[Edit], env: &CompileEnv) -> PolicyIr {
    let (_dir, src) = source(edits);
    let c = compile(&src, env).unwrap_or_else(|d| panic!("{d:#?}"));
    assert!(c.warnings.is_empty(), "{:#?}", c.warnings);
    c.ir
}

#[test]
fn example_a_compiles_to_its_ir() {
    // contract: POL-022 (worked example A compiles to the decision vectors' IR)
    let ir = compiled(&[], &local_env());
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/decisions/example-a.ir.json");
    let expected: PolicyIr = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(comparable(&ir), comparable(&expected));
    insta::assert_snapshot!("example_a_ir", serde_json::to_string_pretty(&ir).unwrap());
    let server = compiled(&[], &with_server(server_env()));
    assert_eq!(server, ir, "the server inputs change nothing for example A");
}

#[test]
fn sec_006_mcp_only_via_relay() {
    // contract: POL-014 (SEC-006: no egress reaches the relay host, and every tool access is a
    // relay endpoint)
    let ir = compiled(&[], &local_env());
    for agent in ir.projects.values().flat_map(|p| p.agents.values()) {
        let relay = crate::checks::hosts::Target::host(&"host.openshell.internal".parse().unwrap());
        for e in &agent.runtime.egress {
            assert!(!crate::checks::hosts::Target::host(&e.host).overlaps(&relay));
        }
        let servers: Vec<_> = agent.tool_access.keys().collect();
        let endpoints: Vec<_> = agent
            .runtime
            .tool_endpoints
            .iter()
            .map(|t| &t.server)
            .collect();
        assert_eq!(servers, endpoints);
        for t in &agent.runtime.tool_endpoints {
            assert_eq!(t.relay_path, format!("/tools/{}/mcp", t.server));
        }
    }
    let relay = add_egress(
        "  - name: relay\n    host: host.openshell.internal\n    ports: [7450]\n    protocol: tcp\n",
    );
    let got = errors(&[relay], &local_env());
    assert_eq!(got, [("E0607".into(), AGENT.into(), 19, 11)]);
}

#[test]
fn pol_023_undeclared_tool_absent_from_ir() {
    // contract: POL-023 (a pattern cannot name an undeclared tool, and no rule or prefilter
    // holds one)
    let ir = compiled(&[], &local_env());
    for p in ir.projects.values() {
        for a in p.agents.values() {
            for (server, access) in &a.tool_access {
                let declared = &p.tool_servers[server].tools;
                for r in &access.rules {
                    assert!(r.tools.iter().all(|t| declared.contains_key(t)), "{}", r.id);
                }
            }
            for t in &a.runtime.tool_endpoints {
                let declared = &p.tool_servers[&t.server].tools;
                assert!(t.prefilter_tools.iter().all(|x| declared.contains_key(x)));
                assert!(t.denied_tools.iter().all(|x| declared.contains_key(x)));
            }
        }
    }
    let drop_db = replace(
        AGENT,
        "tools: [scale_deployment]",
        "tools: [scale_deployment, drop_db]",
    );
    assert_eq!(
        errors(&[drop_db], &local_env()),
        [("E0405".into(), AGENT.into(), 31, 35)]
    );
}

#[test]
fn pol_004_provider_names_resolve() {
    // contract: POL-004 (server-side, a provider must be registered in the project)
    let mut none = server_env();
    none.registered_providers.clear();
    let got = errors(&[], &with_server(none));
    assert_eq!(got, [("E0404".into(), AGENT.into(), 12, 13)]);
    let ir = compiled(&[], &with_server(server_env()));
    let agent = &ir.projects["sre"].agents["sre-agent"];
    let providers: Vec<_> = agent
        .runtime
        .providers
        .iter()
        .map(ProviderName::as_str)
        .collect();
    assert_eq!(providers, ["anthropic"]);
}

/// Example A with project `sre` renamed to `to`.
fn renamed(to: &str) -> BTreeMap<String, String> {
    example_files()
        .into_iter()
        .map(|(path, text)| {
            let path = path.replacen("projects/sre/", &format!("projects/{to}/"), 1);
            let text = text.replacen("name: sre\n", &format!("name: {to}\n"), 1);
            (path, text)
        })
        .collect()
}

#[test]
fn reserved_project_only_with_flag() {
    // R74: `fort-` projects only with `allow_reserved_projects`; nothing else differs.
    let (_dir, src) = source_of(&renamed("fort-probe"));
    let diags = compile(&src, &local_env()).unwrap_err();
    let file = "projects/fort-probe/project.yaml";
    assert_eq!(
        found(&diags, Severity::Error),
        [("E0209".into(), file.into(), 2, 7)]
    );
    let flagged = CompileEnv {
        allow_reserved_projects: true,
        ..local_env()
    };
    let probe = compile(&src, &flagged).unwrap().ir;
    let text = serde_json::to_string(&comparable(&probe)).unwrap();
    let back: serde_json::Value = serde_json::from_str(&text.replace("fort-probe", "sre")).unwrap();
    assert_eq!(back, comparable(&compiled(&[], &flagged)));
}

#[test]
fn openshell_default_project_refused() {
    // SPA-726: `default` is OpenShell's built-in workspace, so a project of that name could
    // never become ready. E0210 refuses it, and the probe flag does not lift it.
    let (_dir, src) = source_of(&renamed("default"));
    let expected = [(
        "E0210".to_owned(),
        "projects/default/project.yaml".to_owned(),
        2,
        7,
    )];
    let flagged = CompileEnv {
        allow_reserved_projects: true,
        ..local_env()
    };
    for env in [local_env(), flagged] {
        let diags = compile(&src, &env).unwrap_err();
        assert_eq!(found(&diags, Severity::Error), expected);
    }
}

#[test]
fn unused_ruleset_is_validated() {
    // contract: POL-015 (design/01 §3.1 step 4: a ruleset no agent uses is still checked)
    let ruleset = |name: &str, server: &str, tools: &str, when: &str| {
        let file = format!("projects/sre/rulesets/{name}.yaml");
        let text = format!(
            "kind: Ruleset\nname: {name}\nserver: {server}\nrules:\n  - id: r\n    tools: [{tools}]\n{when}    outcome: deny\n    reason: blocked\n"
        );
        write(&file, &text)
    };
    let backref = "    when:\n      - { arg: $.q, regex: \"(a)\\\\1\" }\n";
    let edits = [
        ruleset("no-server", "nope", "get_logs", ""),
        ruleset("no-tool", "ops", "drop_db", ""),
        ruleset("backref", "ops", "get_logs", backref),
    ];
    let got = errors(&edits, &local_env());
    let want = [
        ("E0502", "projects/sre/rulesets/backref.yaml", 8, 9),
        ("E0401", "projects/sre/rulesets/no-server.yaml", 3, 9),
        ("E0405", "projects/sre/rulesets/no-tool.yaml", 6, 13),
    ];
    let want: Vec<_> = want
        .iter()
        .map(|(c, f, l, k)| ((*c).to_owned(), (*f).to_owned(), *l, *k))
        .collect();
    assert_eq!(got, want);
}

/// An engine whose `load` always fails.
struct Broken;

impl PolicyEngine for Broken {
    fn id(&self) -> EngineId {
        ReferenceEngine.id()
    }
    fn load(&self, _: &PolicyIr) -> Result<LoadedPolicy, PolicyError> {
        Err(PolicyError::Validation("bad artefact".into()))
    }
    fn decide_tool_call(&self, p: &LoadedPolicy, c: &ToolCallContext<'_>) -> Verdict {
        ReferenceEngine.decide_tool_call(p, c)
    }
    fn decide_model_call(&self, p: &LoadedPolicy, c: &ModelCallContext) -> Verdict {
        ReferenceEngine.decide_model_call(p, c)
    }
    fn load_authz(&self, ir: &AuthzIr) -> Result<LoadedAuthz, PolicyError> {
        ReferenceEngine.load_authz(ir)
    }
    fn authorize(&self, p: &LoadedAuthz, r: &AuthzRequest) -> AuthzVerdict {
        ReferenceEngine.authorize(p, r)
    }
    fn export(&self, p: &LoadedPolicy) -> EngineArtifacts {
        ReferenceEngine.export(p)
    }
}

#[test]
fn engine_failure_is_e0901() {
    // design/01 §3.1 step 8: an IR the engine refuses rejects the bundle (E0901).
    let env = CompileEnv {
        engine: Arc::new(Broken),
        ..local_env()
    };
    let (_dir, src) = source(&[]);
    let diags = compile(&src, &env).unwrap_err();
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].code, DiagCode::E0901);
    assert!(diags[0].message.contains("bad artefact"));
}

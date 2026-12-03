//! The card's TRU-001 tests: the design/16 §3.1 example, a snapshot per fixture bundle, one
//! operand changed, the literal scan, and the summary rules.

use std::collections::BTreeSet;
use std::path::PathBuf;

use fort_core::policy_ir::{AgentKey, Outcome, PolicyIr, PredicateOp, Quantifier, RuleIr, Scalar};
use regex::Regex;

use super::{AgentCard, ToolSummary, agent_card, render_text};
use crate::compile::compile;
use crate::compile_tests::local_env;
use crate::eval::fixture_tests::{ask, n, rule};
use crate::eval::property_tests::ir_with;
use crate::source::layout::BundleSource;

fn manifest() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub(crate) fn key(project: &str, agent: &str) -> AgentKey {
    AgentKey {
        project: n(project),
        agent: n(agent),
    }
}

/// design/14 §2.5's policy repo, compiled as `fort explain agent --from` does.
pub(crate) fn sre_ir() -> PolicyIr {
    let dir = manifest().join("tests/fixtures/sre-policy");
    let c = compile(&BundleSource::Dir(dir), &local_env()).unwrap_or_else(|d| panic!("{d:#?}"));
    c.ir
}

pub(crate) fn vector_ir(name: &str) -> PolicyIr {
    let path = manifest().join(format!("tests/vectors/decisions/{name}.ir.json"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The fixed example's text block in design/16 §3.1.
fn doc_example() -> String {
    let doc =
        std::fs::read_to_string(manifest().join("../../docs/design/16-trust-features.md")).unwrap();
    let from = doc.find("**Example**").unwrap();
    let rest = &doc[from..];
    let start = rest.find("```text\n").unwrap() + "```text\n".len();
    let end = rest[start..].find("```").unwrap();
    rest[start..start + end].to_owned()
}

/// The two hash prefixes of the provenance line, which the doc shows as examples.
fn without_hashes(text: &str) -> String {
    let re = Regex::new(r"bundle [0-9a-f]{8}…, IR [0-9a-f]{8}…").unwrap();
    re.replace_all(text, "bundle <hash>…, IR <hash>…")
        .into_owned()
}

// contract: TRU-001
#[test]
fn tru_001_card_sre_agent() {
    let ir = sre_ir();
    let card = agent_card(&ir, &key("sre", "sre-agent")).unwrap();
    let text = render_text(&card, 100);
    assert_eq!(without_hashes(&text), without_hashes(&doc_example()));
    // The JSON half is fort-cli's `tru_001_card_sre_agent` (the proto3 mapping lives there).
}

/// Every agent of `ir`, rendered at the default width.
fn texts(ir: &PolicyIr) -> String {
    let mut out = String::new();
    for p in ir.projects.values() {
        for a in p.agents.values() {
            out.push_str(&render_text(&agent_card(ir, &a.key).unwrap(), 100));
            out.push('\n');
        }
    }
    out
}

// contract: TRU-001
#[test]
fn tru_001_card_per_fixture() {
    insta::assert_snapshot!("example_a", texts(&vector_ir("example-a")));
    insta::assert_snapshot!("example_b", texts(&vector_ir("example-b")));
    insta::assert_snapshot!("sre_policy", texts(&sre_ir()));
}

fn rules_mut<'a>(ir: &'a mut PolicyIr, p: &str, a: &str, s: &str) -> &'a mut Vec<RuleIr> {
    let agent = ir.projects.get_mut(p).unwrap().agents.get_mut(a).unwrap();
    &mut agent.tool_access.get_mut(s).unwrap().rules
}

// contract: TRU-001
#[test]
fn tru_001_rule_change_changes_card() {
    let before_ir = vector_ir("example-a");
    let mut after_ir = before_ir.clone();
    let id = "sre/rulesets/ops-guardrails#no-system-namespaces";
    let r = rules_mut(&mut after_ir, "sre", "sre-agent", "ops")
        .iter_mut()
        .find(|r| r.id.as_str() == id)
        .unwrap();
    let PredicateOp::In(set) = &mut r.predicates[0].op else {
        panic!("not an in");
    };
    // Same length, same sort position: only the operand's text changes.
    set.items[0] = Scalar::Str("kube-publix".into());
    let k = key("sre", "sre-agent");
    let (before, after) = (
        agent_card(&before_ir, &k).unwrap(),
        agent_card(&after_ir, &k).unwrap(),
    );
    assert_ne!(before, after);
    for (b, a) in before.servers.iter().zip(&after.servers) {
        for (bt, at) in b.tools.iter().zip(&a.tools) {
            for (bl, al) in bt.lines.iter().zip(&at.lines) {
                if bl.rule_id.as_str() == id {
                    assert_ne!(bl.conditions, al.conditions);
                    assert_eq!(
                        (&bl.outcome, &bl.reason, &bl.ask),
                        (&al.outcome, &al.reason, &al.ask)
                    );
                } else {
                    assert_eq!(bl, al);
                }
            }
            assert_eq!((bt.summary, bt.otherwise), (at.summary, at.otherwise));
        }
    }
    let (bt, at) = (render_text(&before, 100), render_text(&after, 100));
    let (bl, al): (Vec<&str>, Vec<&str>) = (bt.lines().collect(), at.lines().collect());
    assert_eq!(bl.len(), al.len());
    let changed: Vec<(&str, &str)> = bl
        .iter()
        .zip(&al)
        .filter(|(b, a)| b != a)
        .map(|(b, a)| (*b, *a))
        .collect();
    assert!(!changed.is_empty());
    for (b, a) in changed {
        assert_eq!(b.replace("kube-public", "kube-publix"), a);
    }
}

/// Every string literal of `src`, comments skipped.
fn literals(src: &str) -> Vec<String> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match (b[i], b.get(i + 1).copied()) {
            (b'/', Some(b'/')) => i = src[i..].find('\n').map_or(b.len(), |e| i + e),
            (b'/', Some(b'*')) => i = src[i..].find("*/").map_or(b.len(), |e| i + e + 2),
            (b'\'', Some(b'\\')) => i = src[i + 2..].find('\'').map_or(b.len(), |e| i + e + 3),
            (b'\'', _) if b.get(i + 2) == Some(&b'\'') => i += 3,
            (b'r', Some(b'"' | b'#')) if i == 0 || !b[i - 1].is_ascii_alphanumeric() => {
                let hashes = src[i + 1..].bytes().take_while(|c| *c == b'#').count();
                let open = i + 2 + hashes;
                let close = format!("\"{}", "#".repeat(hashes));
                let end = src[open..].find(&close).unwrap() + open;
                out.push(src[open..end].to_owned());
                i = end + close.len();
            }
            (b'"', _) => {
                let mut j = i + 1;
                while b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                out.push(src[i + 1..j].to_owned());
                i = j + 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// Names from the fixture policies a phrase must never contain.
fn fixture_words() -> BTreeSet<String> {
    let mut words = BTreeSet::new();
    for ir in [vector_ir("example-a"), vector_ir("example-b"), sre_ir()] {
        for p in ir.projects.values() {
            words.insert(p.name.to_string());
            for s in p.tool_servers.values() {
                words.insert(s.name.to_string());
                words.extend(s.tools.keys().map(ToString::to_string));
            }
            for a in p.agents.values() {
                words.insert(a.key.agent.to_string());
                words.extend(a.runtime.providers.iter().map(ToString::to_string));
                words.extend(a.runtime.egress.iter().map(|e| e.name.to_string()));
                for r in a.tool_access.values().flat_map(|t| &t.rules) {
                    words.extend(r.reason.iter().map(ToString::to_string));
                    for p in &r.predicates {
                        words.extend(
                            p.path
                                .text
                                .trim_start_matches("$.")
                                .split(['.', '['])
                                .map(String::from),
                        );
                    }
                }
            }
        }
    }
    words.retain(|w| w.len() > 3);
    words
}

// contract: TRU-001
#[test]
fn tru_001_no_tool_specific_literals() {
    let dir = manifest().join("src/card");
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
    let table: BTreeSet<String> = literals(&read("phrase.rs")).into_iter().collect();
    let placeholders = Regex::new(r"\{[^{}]*\}").unwrap();
    let words = fixture_words();
    for f in ["mod.rs", "build.rs", "render.rs", "phrase.rs"] {
        for lit in literals(&read(f)) {
            let lower = lit.to_ascii_lowercase();
            for w in &words {
                assert!(
                    !lower.contains(w.as_str()),
                    "{f}: `{lit}` names `{w}` from a fixture"
                );
            }
            let prose = placeholders.replace_all(&lit, "");
            if f != "phrase.rs" && prose.chars().any(|c| c.is_ascii_alphabetic()) {
                assert!(
                    table.contains(&lit),
                    "{f}: `{lit}` is prose outside phrase.rs"
                );
            }
        }
    }
    // The scan finds what it looks for.
    assert!(table.contains("Network"));
    assert_eq!(
        literals("x(\"a\\\"b\", '\"', r#\"c\"#) // \"d\""),
        ["a\\\"b", "c"]
    );
}

fn summary_of(rules: Vec<RuleIr>) -> (ToolSummary, Option<Outcome>) {
    let ir = ir_with(rules);
    let card = agent_card(&ir, &key("p", "a")).unwrap();
    let t0 = &card.servers[0].tools[0];
    (t0.summary, t0.otherwise)
}

fn r(i: u8, outcome: Outcome, conditional: bool) -> RuleIr {
    let when = if conditional {
        vec![("$.s", PredicateOp::Present)]
    } else {
        vec![]
    };
    let reason = (outcome != Outcome::Allow).then_some("why");
    let opts = (outcome == Outcome::Ask).then(|| ask(15, false, None));
    let tools: BTreeSet<String> = BTreeSet::from(["t0".to_owned()]);
    rule(
        &format!("p/agents/a#r{i}"),
        outcome,
        tools,
        when,
        reason,
        opts,
    )
}

#[test]
fn card_summary_rules() {
    use Outcome::{Allow, Ask, Deny};
    use ToolSummary::*;
    let deny = Some(Deny);
    let cases = [
        (vec![], (NeverAllowed, deny)),
        (vec![r(1, Deny, false)], (AlwaysDenied, deny)),
        (
            vec![r(1, Deny, false), r(2, Allow, false)],
            (AlwaysDenied, None),
        ),
        (vec![r(1, Allow, false)], (AlwaysAllowed, None)),
        (
            vec![r(1, Allow, false), r(2, Allow, true)],
            (AlwaysAllowed, None),
        ),
        // A conditional ask next to a condition-free allow: some calls need approval (POL-008).
        (
            vec![r(1, Allow, false), r(2, Ask, true)],
            (Conditional, None),
        ),
        (vec![r(1, Ask, false)], (AlwaysNeedsApproval, None)),
        (
            vec![r(1, Ask, false), r(2, Allow, true)],
            (Conditional, None),
        ),
        (vec![r(1, Deny, true)], (Conditional, deny)),
        (vec![r(1, Allow, true)], (Conditional, deny)),
        (vec![r(1, Ask, true), r(2, Deny, true)], (Conditional, deny)),
    ];
    for (rules, want) in cases {
        let ids: Vec<String> = rules.iter().map(|r| r.id.to_string()).collect();
        assert_eq!(summary_of(rules), want, "{ids:?}");
    }
}

#[test]
fn card_unknown_agent_and_determinism() {
    let ir = sre_ir();
    assert!(agent_card(&ir, &key("sre", "nobody")).is_none());
    assert!(agent_card(&ir, &key("nope", "sre-agent")).is_none());
    let k = key("sre", "sre-agent");
    let (a, b): (AgentCard, AgentCard) =
        (agent_card(&ir, &k).unwrap(), agent_card(&ir, &k).unwrap());
    assert_eq!(a, b);
    assert_eq!(render_text(&a, 100), render_text(&b, 100));
    // A wildcard predicate shows its quantifier.
    let mut wild = r(1, Outcome::Allow, false);
    wild.predicates = r(1, Outcome::Allow, true).predicates;
    wild.predicates[0].path = crate::eval::fixture_tests::path("$.tags[*].name");
    wild.predicates[0].each = Some(Quantifier::All);
    let card = agent_card(&ir_with(vec![wild]), &key("p", "a")).unwrap();
    let c = &card.servers[0].tools[0].lines[0].conditions[0];
    assert_eq!(
        (c.path.as_str(), c.phrase.as_str()),
        (
            "every item of tags, its name",
            "every item of tags, its name is given"
        )
    );
}

/// The starts of lines, at any indent, that look like the card's own structure: an outcome
/// line, a tool line or a rule line (the operand added below changes only what follows).
fn structural(text: &str) -> Vec<String> {
    let labels = ["DENIED ", "ALLOWED ", "NEEDS APPROVAL ", "otherwise "];
    text.lines()
        .filter(|l| {
            let body = l.trim_start();
            labels.iter().any(|p| body.starts_with(p))
                || body.starts_with("get_logs")
                || body.starts_with("(rule ")
        })
        .map(|l| l.chars().take(24).collect())
        .collect()
}

// contract: TRU-001
#[test]
fn tru_001_hostile_text_cannot_forge_lines() {
    let honest_ir = sre_ir();
    let k = key("sre", "sre-agent");
    let honest = render_text(&agent_card(&honest_ir, &k).unwrap(), 100);
    let forge = "Ops\n  get_logs\n    DENIED          always   (rule x)";
    let mut ir = honest_ir.clone();
    let p = ir.projects.get_mut("sre").unwrap();
    p.tool_servers.get_mut("ops").unwrap().description =
        format!("{forge}\r\n\u{2028}\u{2029}\u{202E}gnp.exe\u{200B}x");
    // Spaces can place a word at the start of a wrapped line, too.
    let spaced = format!("{} get_logs ALLOWED always", "word ".repeat(19));
    let agent = p.agents.get_mut("sre-agent").unwrap();
    agent.description = format!("{forge}\u{2028}    DENIED          always {spaced}");
    for r in &mut agent.tool_access.get_mut("ops").unwrap().rules {
        if let Some(a) = &mut r.ask {
            a.summary = Some(format!("{forge}\u{2029}x"));
        }
        if let PredicateOp::In(set) = &mut r.predicates[0].op {
            // Sized so that, split at its spaces, `(rule fake)` would start a line.
            let pad = "y ".repeat(38);
            set.items
                .push(Scalar::Str(format!("{pad}(rule fake)\u{2028}\n{forge}")));
        }
    }
    let text = render_text(&agent_card(&ir, &k).unwrap(), 100);
    // Nothing from the policy starts a line, and nothing invisible or reordering survives.
    assert_eq!(structural(&text), structural(&honest), "{text}");
    assert!(
        !text
            .chars()
            .any(|c| c != '\n' && crate::schema::common::is_deceptive(c)),
        "{text:?}"
    );
    for escaped in [
        "Ops\\n  get_logs\\n",
        "\\r\\n\\u{2028}\\u{2029}\\u{202e}gnp.exe\\u{200b}x",
    ] {
        assert!(text.contains(escaped), "{escaped}: {text}");
    }
}

#![allow(clippy::unwrap_used, reason = "test fixtures")]
use super::{Apply, Diff, Naming, Order, parse, wideners};

/// Apply `id` of bundle `id` on bundle `prev`, carrying a proof with `changes` when given.
fn apply(id: &str, prev: Option<&str>, changes: Option<&str>) -> Apply {
    Apply {
        id: id.to_owned(),
        org: "default".to_owned(),
        bundle: id.as_bytes().to_vec(),
        previous: prev.map(|p| p.as_bytes().to_vec()),
        diff: changes.map(|c| parse(1, &format!(r#"{{"diff":{{"changes":{c}}}}}"#)).unwrap()),
    }
}

fn change(class: &str, project: &str, agent: Option<&str>) -> String {
    let agent = agent.map_or("null".to_owned(), |a| format!("\"{a}\""));
    format!(r#"{{"class":"{class}","project":"{project}","agent":{agent}}}"#)
}

fn one(class: &str, agent: Option<&str>) -> String {
    format!("[{}]", change(class, "p", agent))
}

fn run<'a>(
    applies: &'a [Apply],
    head: &str,
    last: &str,
    agent: &str,
) -> (Option<&'a str>, Vec<&'a str>) {
    let order = Order::of(applies, &[("default".to_owned(), head.to_owned())]);
    wideners(applies, &order, ("default", last), ("p", agent))
}

#[test]
fn names_reads_each_change() {
    let env = format!(
        "[{},{},{},{}]",
        change("widening", "p", Some("a")),
        change("narrowing", "q", Some("b")),
        change("other", "q", Some("c")),
        change("widening", "r", None)
    );
    let d = parse(1, &format!(r#"{{"diff":{{"changes":{env}}}}}"#)).unwrap();
    assert_eq!(d.names("p", "a"), Naming::Certain);
    assert_eq!(
        d.names("q", "b"),
        Naming::Certain,
        "a narrowing is a change"
    );
    assert_eq!(
        d.names("q", "c"),
        Naming::Maybe,
        "other may be metadata only"
    );
    assert_eq!(d.names("r", "z"), Naming::Maybe);
    assert_eq!(
        d.names("p", "b"),
        Naming::Maybe,
        "unnamed is never ruled out"
    );
    assert_eq!(Diff::All.names("x", "y"), Naming::Maybe);
}

#[test]
fn parse_fails_closed() {
    let none = r#"{"diff":{"changes":[{"class":"widening"}]}}"#;
    assert_eq!(parse(1, none), Ok(Diff::All));
    assert_eq!(parse(1, r#"{"diff":{}}"#), Ok(Diff::All));
    let truncated = r#"{"diff":{"changes":[{"class":"other","code":"D199"}]}}"#;
    assert_eq!(parse(1, truncated), Ok(Diff::All), "D199 names no project");
    for bad in [
        "not json",
        r#"{"nodiff":1}"#,
        r#"{"diff":{"changes":7}}"#,
        r#"{"diff":{"changes":[{"project":"p"}]}}"#,
        r#"{"diff":{"changes":[{"class":"widening","project":7}]}}"#,
    ] {
        assert!(parse(1, bad).is_err(), "{bad}");
    }
    assert!(parse(2, "{}").is_err());
}

// contract: APR-003 (Codex P0 on #441, round 1: a project-level widening after the agent's own
// never replaces it; both bars stay, and nothing the chain puts after the last changer counts)
#[test]
fn wideners_keep_every_bar_the_history_cannot_rule_out() {
    let x = one("widening", Some("x"));
    let p = one("widening", None);
    let applies = [
        apply("alice", None, Some(&x)),
        apply("bob", Some("alice"), Some(&p)),
        apply("robot", Some("bob"), None),
        apply("later", Some("robot"), Some(&x)),
    ];
    assert_eq!(
        run(&applies, "later", "robot", "x"),
        (Some("alice"), vec!["bob"])
    );
    assert_eq!(run(&applies, "later", "bob", "x"), (Some("bob"), vec![]));
    assert_eq!(
        run(&applies, "later", "robot", "y"),
        (None, vec!["alice", "bob"])
    );
    assert_eq!(
        run(&applies, "later", "later", "x"),
        (Some("later"), vec![])
    );
}

// contract: APR-003 (Codex P1 on #441, round 2: a proof-bearing apply that narrows X is X's
// widener, as the live writer records it, though it widened only Y)
#[test]
fn wideners_count_a_narrowing_in_a_proof_bearing_apply() {
    let mixed = format!(
        "[{},{}]",
        change("widening", "p", Some("y")),
        change("narrowing", "p", Some("x"))
    );
    let applies = [
        apply("w1", None, Some(&one("widening", Some("x")))),
        apply("w2", Some("w1"), Some(&mixed)),
        apply("n3", Some("w2"), None),
    ];
    assert_eq!(run(&applies, "n3", "n3", "x"), (Some("w2"), vec![]));
}

// contract: APR-003 (Codex P0 on #441, round 2: order is the commit chain, never the clock;
// where the chain is ambiguous, a bundle applied twice, every widening there is kept)
#[test]
fn wideners_follow_the_chain_and_keep_what_it_cannot_order() {
    let x = one("widening", Some("x"));
    // `again` re-applies bundle `base`, so the chain stops at it: `w1` and `w0` are unordered.
    let mut again = apply("again", Some("w1"), Some(&x));
    again.bundle = b"base".to_vec();
    let applies = [
        apply("base", None, None),
        apply("w0", Some("base"), Some(&x)),
        apply("w1", Some("w0"), Some(&x)),
        again,
        apply("n4", Some("base"), None),
    ];
    let (primary, maybe) = run(&applies, "n4", "n4", "x");
    assert_eq!(primary, None, "no certain widener is provably newest");
    assert_eq!(maybe, vec!["w0", "w1", "again"]);
}

// contract: APR-003 (Codex P0 on #441, round 3: Bob's W2 reorders X's rules and widens Y; the
// stored diff names only Y, but the live path counts the reorder as a change of X, so W2 stays a
// possible widener of X beside Alice's W1)
#[test]
fn wideners_keep_an_apply_whose_diff_omits_the_agent() {
    let applies = [
        apply("w1", None, Some(&one("widening", Some("x")))),
        apply("w2", Some("w1"), Some(&one("widening", Some("y")))),
        apply("n3", Some("w2"), None),
    ];
    assert_eq!(run(&applies, "n3", "n3", "x"), (Some("w1"), vec!["w2"]));
}

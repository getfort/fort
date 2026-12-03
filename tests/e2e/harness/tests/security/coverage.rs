//! The two checks that keep the suite honest, with no machine needed (task M18d): every threat
//! of design/12 §3.1 has a row and a test, and every fuzz target is built and scheduled
//! (MCP-005).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::table::{Kind, THREATS};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn security_dir() -> PathBuf {
    root().join("tests/e2e/harness/tests/security")
}

/// Rows of design/12 §3.1: the number and the contract ids of the last column.
fn design_rows() -> Vec<(u8, Vec<String>)> {
    let text =
        fs::read_to_string(root().join("docs/design/12-threat-model.md")).expect("design/12");
    let mut rows = Vec::new();
    for line in text.lines() {
        let cells: Vec<&str> = line
            .trim()
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        let Some(Ok(nn)) = cells.first().map(|c| c.parse::<u8>()) else {
            continue;
        };
        let contracts = cells
            .last()
            .map(|c| {
                c.split(',')
                    .map(|id| id.trim().trim_matches('*').trim().to_owned())
                    .filter(|id| !id.is_empty() && !id.starts_with('—'))
                    .collect()
            })
            .unwrap_or_default();
        rows.push((nn, contracts));
    }
    rows
}

/// Every `fn threat_<nn>_<slug>` in the suite's sources: (name, file stem, `#[ignore]` above it).
fn tests_named_for_threats() -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(security_dir()).expect("tests/e2e/harness/tests/security") {
        let path = entry.expect("dir entry").path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();
        let text = fs::read_to_string(&path).expect("source");
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let Some(rest) = line.trim_start().strip_prefix("fn threat_") else {
                continue;
            };
            let name = format!("threat_{}", rest.split('(').next().unwrap_or(""));
            let ignored = lines[..i]
                .iter()
                .rev()
                .take_while(|l| l.trim_start().starts_with("#[") || l.trim().is_empty())
                .any(|l| l.contains("#[ignore"));
            out.push((name, stem.clone(), ignored));
        }
    }
    out
}

/// The rows are design/12's, in order, with its contracts.
fn check_rows_against_design() {
    let design = design_rows();
    assert_eq!(design.len(), 53, "design/12 §3.1 has 53 threats");
    let numbers: Vec<u8> = THREATS.iter().map(|t| t.nn).collect();
    assert_eq!(
        numbers,
        (1..=53).collect::<Vec<u8>>(),
        "one row per number, in order"
    );
    for ((nn, contracts), threat) in design.iter().zip(THREATS) {
        assert_eq!(*nn, threat.nn);
        assert_eq!(
            contracts.iter().map(String::as_str).collect::<Vec<_>>(),
            threat.contracts,
            "threat {nn}: the contracts of design/12 changed"
        );
    }
}

/// One test per row that has a mitigation, `#[ignore]`d, in the right kind of module; no test
/// without a row.
fn check_tests_against_rows() {
    let tests = tests_named_for_threats();
    let mut wanted = BTreeSet::new();
    for t in THREATS {
        if t.kind == Kind::None {
            assert!(
                t.slug.is_empty() && t.contracts.is_empty(),
                "threat {}",
                t.nn
            );
            assert!(!t.reason.is_empty(), "threat {} has no reason", t.nn);
            continue;
        }
        let name = format!("threat_{:02}_{}", t.nn, t.slug);
        let found: Vec<_> = tests.iter().filter(|(n, _, _)| *n == name).collect();
        assert_eq!(found.len(), 1, "{name} must exist exactly once");
        let (_, file, ignored) = found[0];
        assert!(
            ignored,
            "{name} must be #[ignore] (it needs the installed machine)"
        );
        assert_eq!(
            t.kind == Kind::Destructive,
            file.starts_with('z'),
            "{name}: destructive tests, and only those, live in a z* module"
        );
        wanted.insert(name);
    }
    for (name, _, _) in &tests {
        assert!(wanted.contains(name), "{name} is in no row of the table");
    }
}

#[test]
fn table_matches_design_12() {
    check_rows_against_design();
    check_tests_against_rows();
    assert_eq!(THREATS.iter().filter(|t| t.kind == Kind::None).count(), 5);
}

// contract: MCP-005
#[test]
fn fuzz_inventory() {
    let dir = root().join("fuzz/fuzz_targets");
    let cargo = fs::read_to_string(root().join("fuzz/Cargo.toml")).expect("fuzz/Cargo.toml");
    let workflow = fs::read_to_string(root().join(".github/workflows/fuzz.yml")).expect("fuzz.yml");
    let mut targets = Vec::new();
    for entry in fs::read_dir(&dir).expect("fuzz/fuzz_targets") {
        let path = entry.expect("dir entry").path();
        if path.extension().is_some_and(|e| e == "rs") {
            targets.push(
                path.file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_owned(),
            );
        }
    }
    targets.sort();
    // design/12 §7: parse_mcp, the relay header parser, the OTLP decoder, the Slack payload.
    for needed in ["parse_mcp", "relay_headers", "otlp", "slack_payload"] {
        assert!(
            targets.iter().any(|t| t == needed),
            "fuzz target {needed} is missing"
        );
    }
    for t in &targets {
        let bin = format!("[[bin]]\nname = \"{t}\"\npath = \"fuzz_targets/{t}.rs\"");
        assert!(
            cargo.contains(&bin),
            "{t} has no [[bin]] entry in fuzz/Cargo.toml"
        );
        assert!(
            workflow.contains(&format!("fuzz run {t} ")),
            "{t} is not a step of fuzz.yml"
        );
    }
    // Targets run one after another, 600 s each on the schedule, plus the build.
    let minutes: usize = workflow
        .lines()
        .find_map(|l| l.trim().strip_prefix("timeout-minutes:"))
        .and_then(|v| v.trim().parse().ok())
        .expect("a job timeout in fuzz.yml");
    assert!(
        minutes >= targets.len() * 10 + 20,
        "fuzz.yml's timeout ({minutes} min) does not cover {} targets",
        targets.len()
    );
}

/// `images/driver` is a byte copy of M18b's shared Dockerfile (its header says so), so a change
/// there cannot leave this suite building a different driver image.
#[test]
fn driver_image_matches_the_shared_driver() {
    let read = |p: &str| fs::read(root().join(p)).unwrap_or_else(|e| panic!("{p}: {e}"));
    assert_eq!(
        read("tests/e2e/security/images/driver/Dockerfile"),
        read("tests/e2e/common/driver/Dockerfile"),
        "images/driver/Dockerfile matches common/driver/Dockerfile"
    );
}

/// The suite builds M16b's probe image from `examples/probe` (`images/probe/context`), with a
/// Dockerfile equal to `examples/probe/Dockerfile` from its pinned `FROM` line on.
#[test]
fn probe_image_matches_m16b() {
    let from_line_on = |path: &str| -> Vec<String> {
        let text = fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
        text.lines()
            .skip_while(|l| !l.starts_with("FROM "))
            .map(str::to_owned)
            .collect()
    };
    let ours = from_line_on("tests/e2e/security/images/probe/Dockerfile");
    assert_eq!(ours, from_line_on("examples/probe/Dockerfile"));
    assert!(
        ours.first().is_some_and(|l| l.contains("@sha256:")),
        "the probe's base is pinned by digest"
    );
    let context = fs::read_to_string(root().join("tests/e2e/security/images/probe/context"))
        .expect("images/probe/context");
    assert_eq!(context.trim(), "examples/probe");
}

/// The fixture policy the world applies is where setup reads it (VM run 3 found the wrong path).
#[test]
fn fixture_policy_is_where_setup_reads_it() {
    let dir = crate::world::fixture_policy(&root());
    assert!(dir.join("fort.yaml").is_file(), "{}", dir.display());
}

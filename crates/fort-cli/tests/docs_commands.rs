//! The guide's command lines (M20b): every `fort …` line in a `bash` block parses with the
//! shipped command tree, and none is a command deferred past v0 (build-plan M20b, #205).
//! Parsing proves a command exists, not that it works: the tree already accepts the deferred
//! commands, which is why `docs_deferred_commands_not_documented` is its own test.

#![allow(clippy::unwrap_used, clippy::panic)]

mod docs_support;

use clap::error::ErrorKind;
use docs_support::{commands, guide, guide_files, links};

/// The path of subcommands a parsed line selected, e.g. `["admin", "recover"]`.
fn path(m: &clap::ArgMatches) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = m;
    while let Some((name, sub)) = cur.subcommand() {
        out.push(name.to_owned());
        cur = sub;
    }
    out
}

fn parse(args: &[String]) -> Result<clap::ArgMatches, clap::Error> {
    let line = std::iter::once("fort".to_owned()).chain(args.iter().cloned());
    fort_cli::command().try_get_matches_from(line)
}

// contract: OPS-015 (the backup command lines of install.md and operations.md)
#[test]
fn docs_commands_exist() {
    // OPS-015: both pages keep the three backup commands, which the loop below then parses.
    for page in ["docs/guide/install.md", "docs/guide/operations.md"] {
        let text = guide(page);
        for cmd in [
            "fort backup create",
            "fort backup verify",
            "fort backup restore",
        ] {
            assert!(text.contains(cmd), "{page} does not show `{cmd}` (OPS-015)");
        }
    }
    // The test cannot pass vacuously: the extractor finds a real line, and the tree refuses a
    // command that does not exist.
    let sample = commands("sample.md", "```bash\nfort frobnicate --now\n```\n");
    assert_eq!(sample.len(), 1);
    assert!(parse(&sample[0].args).is_err());

    let mut bad = Vec::new();
    let mut total = 0;
    for (file, text) in guide_files() {
        for c in commands(&file, &text) {
            total += 1;
            match parse(&c.args) {
                Ok(_) => {}
                Err(e)
                    if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {}
                Err(e) => bad.push(format!(
                    "{}:{}: fort {}: {}",
                    c.file,
                    c.line,
                    c.args.join(" "),
                    e.kind()
                )),
            }
        }
    }
    assert!(total > 0, "the guide has no command lines");
    assert!(
        bad.is_empty(),
        "commands that do not parse:\n{}",
        bad.join("\n")
    );
}

/// Deferred past v0 (card M20b as changed by #205; M15e2). Shrinks when those commands ship.
const DEFERRED: &[&[&str]] = &[
    &["upgrade"],
    &["rollback"],
    &["uninstall"],
    &["logs"],
    &["admin", "recover"],
];

#[test]
fn docs_deferred_commands_not_documented() {
    let mut bad = Vec::new();
    for (file, text) in guide_files() {
        for c in commands(&file, &text) {
            let Ok(m) = parse(&c.args) else { continue };
            let p = path(&m);
            for d in DEFERRED {
                if p.len() >= d.len() && p.iter().zip(d.iter()).all(|(a, b)| a == b) {
                    bad.push(format!("{}:{}: fort {}", c.file, c.line, c.args.join(" ")));
                }
            }
        }
        for (line, target) in links(&text) {
            let name = target.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
            if name.contains("upgrade") {
                bad.push(format!("{file}:{line}: links an upgrade guide ({target})"));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "deferred commands are documented:\n{}",
        bad.join("\n")
    );
}

#[test]
fn docs_command_extractor_reads_the_conventions() {
    let md = "text\n```bash\n$ sudo fort up --yes   # a comment\nFORT_TOKEN=abc fort agent get <project>/<agent>\nfort apply \\\n  ./policy --yes | tee out\necho fort not-a-command\n```\n```text\nfort never parsed\n```\n";
    let c = commands("x.md", md);
    let args: Vec<Vec<String>> = c.iter().map(|c| c.args.clone()).collect();
    assert_eq!(
        args,
        vec![
            vec!["up", "--yes"],
            vec!["agent", "get", "x/x"],
            vec!["apply", "./policy", "--yes"],
        ]
        .into_iter()
        .map(|v| v.into_iter().map(str::to_owned).collect::<Vec<_>>())
        .collect::<Vec<_>>()
    );
}

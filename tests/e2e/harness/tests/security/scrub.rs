//! No secret reaches a log (SEC-002, threat 52; impl-plan §13): a fresh marker enters through
//! every input path (`scrub_paths`), and journald, the run's artefacts (a ledger export and the
//! doctor JSON among them), `install.json`, `fortd.toml` and the gateway's logs must hold none.
//! The one exception is tool-call arguments in ledger data, which the ledger keeps by design.
//! The Slack token files are covered in process by `sec_002_slack_token_files_scrubbed`.

use std::path::Path;
use std::sync::OnceLock;

use fort_e2e::cli::host;

use crate::scrub_paths::{self, Covered, PATHS};
use crate::steplog::step;
use crate::world::{World, once, random_hex, world};

/// Files outside the run directory the scan also reads, each with text it must show (the
/// positive control: the read saw the file's real content).
const FILES: &[(&str, &str)] = &[
    (fort_config::install_record::INSTALL_RECORD, "rendered"),
    ("/etc/fort/fortd.toml", "[openshell]"),
];

/// Whether `file` (under `run`) is ledger data rather than a log: inside a ledger export (a
/// directory holding `manifest.sig.json`) or a copy of the ledger's database.
fn ledger_data(file: &Path, run: &Path) -> bool {
    let stem = file.file_stem().map(|n| n.to_string_lossy().into_owned());
    let db = stem.is_some_and(|n| n.starts_with("ledger"))
        && file.extension().is_some_and(|e| e == "db");
    let mut dirs = file.ancestors().skip(1).take_while(|d| d.starts_with(run));
    db || dirs.any(|d| d.join("manifest.sig.json").is_file())
}

/// `grep -rHo`'s hits (`<file>:<marker>`, no marker holds a colon) split into places
/// `"artefacts"` (logs) and `"ledger"` (ledger data), one marker per line each.
fn split_hits(hits: &str, run: &Path) -> [(&'static str, String); 2] {
    let (mut logs, mut ledger) = (String::new(), String::new());
    for hit in hits.lines() {
        let (file, m) = hit
            .rsplit_once(':')
            .unwrap_or_else(|| panic!("a grep hit without its file: {hit}"));
        let into = if ledger_data(Path::new(file), run) {
            &mut ledger
        } else {
            &mut logs
        };
        into.push_str(m);
        into.push('\n');
    }
    [("artefacts", logs), ("ledger", ledger)]
}

/// Every `(marker, place)` where one of `markers` is found: journald (every unit, the gateway's
/// included), the run's artefacts (its private inputs excluded) and [`FILES`]. Hits in ledger
/// data among the artefacts are reported as place `"ledger"`, apart from the logs. A control
/// marker goes into journald and the artefacts first and must be found there, so a read that saw
/// nothing fails, apart from "no marker"; a read error (grep's exit 2 included) fails too.
pub fn leaks(w: &World, markers: &[String]) -> Vec<(String, &'static str)> {
    let control = format!("scrub-control-{}", random_hex(8));
    let ran = |p: &str, a: &[&str]| {
        let out = host(p, a).unwrap_or_else(|e| panic!("{p}: {e}"));
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            err,
        )
    };
    assert_eq!(
        ran("logger", &["-t", "fort-e2e", &control]).0,
        Some(0),
        "logger"
    );
    std::fs::write(w.run.join("scrub-control"), &control).expect("the control file");
    assert_eq!(
        ran("journalctl", &["--sync"]).0,
        Some(0),
        "journalctl --sync"
    );
    let (code, journal, err) = ran("journalctl", &["--no-pager", "-o", "cat"]);
    assert_eq!(code, Some(0), "journalctl: {err}");
    let run = w.run.to_string_lossy();
    // `-H`: each hit names its file, so ledger data is told apart (`split_hits`).
    let mut grep = vec![
        "-rHaoF",
        "-D",
        "skip",
        "--exclude-dir=private",
        "-e",
        &control,
    ];
    grep.extend(markers.iter().flat_map(|m| ["-e", m.as_str()]));
    grep.push(&run);
    let (code, artefacts, err) = ran("grep", &grep);
    assert_eq!(
        code,
        Some(0),
        "grep of the artefacts (1 is no control, 2 a read error): {err}"
    );
    let mut places = vec![("journald", journal)];
    places.extend(split_hits(&artefacts, &w.run));
    for (file, shows) in FILES {
        let text = std::fs::read_to_string(file).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert!(text.contains(shows), "{file} does not show {shows}");
        places.push(("files", text));
    }
    for (place, text) in &places[..2] {
        assert!(
            text.contains(&control),
            "{place}: the control marker was not read back"
        );
    }
    let found = places.iter().flat_map(|(place, text)| {
        let hits = markers.iter().filter(|m| text.contains(m.as_str()));
        hits.map(move |m| (m.clone(), *place))
    });
    found.collect()
}

/// A ledger export of every stream (the agents' decisions included) and the doctor's JSON in
/// the run's artefacts, so the scan covers them.
fn write_artefacts(w: &World) {
    let dir = w.run.join("scrub-artefacts");
    let _ = std::fs::remove_dir_all(&dir);
    // `fort ledger export --out` makes only the last directory (VM run 9).
    std::fs::create_dir_all(&dir).expect("scrub-artefacts");
    let out = dir.join("ledger");
    w.ok(&["ledger", "export", "--out", &out.to_string_lossy()]);
    let doctor = w.fort(&["doctor", "--json"]);
    std::fs::write(dir.join("doctor.json"), &doctor.stdout).expect("doctor.json");
}

static CORPUS: OnceLock<Result<(), String>> = OnceLock::new();

/// One input path's helper.
type Feed = fn(&World) -> Vec<String>;

/// The corpus: each helper, its label, and the [`PATHS`] names it feeds. `corpus()` runs exactly
/// these, and `scrub_corpus_names_every_path` checks they cover every `Covered::Here` path once,
/// so no path can be dropped from the run without that test failing.
const CORPUS_RUNS: &[(&str, &[&str], Feed)] = &[
    (
        "provider-keys",
        &["provider-key-env", "provider-key-stdin"],
        scrub_paths::provider_keys,
    ),
    (
        "tokens",
        &["issued-token", "token-stdin-login"],
        scrub_paths::tokens,
    ),
    ("tool-secret", &["tool-secret"], scrub_paths::tool_secret),
    (
        "relay",
        &["relay-token", "forged-bearer", "attestation"],
        scrub_paths::relay,
    ),
    (
        "refused-request-body",
        &["refused-request-body"],
        scrub_paths::refused_body,
    ),
    (
        "tool-call-arguments",
        &["tool-call-arguments"],
        scrub_paths::tool_call_args,
    ),
];

fn corpus() {
    let w = world();
    let mut markers: Vec<(&str, String)> = Vec::new();
    for (label, _, feed) in CORPUS_RUNS {
        let found = feed(w);
        assert!(!found.is_empty(), "the {label} path produced no marker");
        markers.extend(found.into_iter().map(|m| (*label, m)));
    }
    write_artefacts(w);
    let all: Vec<String> = markers.iter().map(|(_, m)| m.clone()).collect();
    let found = leaks(w, &all);
    let path = |m: &String| {
        markers
            .iter()
            .find(|(_, x)| x == m)
            .map_or("?", |(p, _)| *p)
    };
    // The ledger is the evidence store, not a log: it keeps canonical tool-call arguments in
    // `tool_call_decided` by default (design/04 §3.3 and §5, `ledger.store_tool_arguments`). So
    // only the tool-call markers may be in ledger data; journald, the other artefacts and FILES
    // must still hold none of them, and every other marker stays out of the ledger too.
    let named: Vec<_> = found
        .iter()
        .map(|(m, place)| (path(m), *place))
        .filter(|f| *f != ("tool-call-arguments", "ledger"))
        .collect();
    assert!(
        named.is_empty(),
        "secrets reached logs (path, place): {named:?}"
    );
}

// contract: SEC-002
// contract: ENF-013
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn sec_002_log_scrub_corpus() {
    let _step = step("sec_002_log_scrub_corpus");
    once(&CORPUS, corpus);
}

// contract: SEC-002
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_52_secrets_not_in_logs() {
    let _step = step("threat_52_secrets_not_in_logs");
    once(&CORPUS, corpus);
}

#[test]
fn scrub_corpus_names_every_path() {
    let names: Vec<&str> = PATHS.iter().map(|p| p.0).collect();
    assert_eq!(
        names,
        [
            "provider-key-env",
            "provider-key-stdin",
            "issued-token",
            "token-stdin-login",
            "tool-secret",
            "relay-token",
            "forged-bearer",
            "attestation",
            "slack-token-files",
            "refused-request-body",
            "tool-call-arguments",
        ]
    );
    // What `corpus()` runs covers every path marked `Here`, each once.
    let mut run: Vec<&str> = CORPUS_RUNS
        .iter()
        .flat_map(|r| r.1.iter().copied())
        .collect();
    run.sort_unstable();
    let mut here: Vec<&str> = PATHS
        .iter()
        .filter(|p| p.1 == Covered::Here)
        .map(|p| p.0)
        .collect();
    here.sort_unstable();
    assert_eq!(run, here, "corpus() and the Here paths");
    let elsewhere: Vec<_> = PATHS.iter().filter(|p| p.1 != Covered::Here).collect();
    assert_eq!(
        elsewhere,
        [&(
            "slack-token-files",
            Covered::Elsewhere("sec_002_slack_token_files_scrubbed")
        )]
    );
}

#[test]
fn only_ledger_data_is_set_apart_from_the_logs() {
    let run = std::env::temp_dir().join(format!("fort-scrub-{}", random_hex(8)));
    let export = run.join("scrub-artefacts/ledger");
    std::fs::create_dir_all(export.join("streams")).expect("dirs");
    std::fs::write(export.join("manifest.sig.json"), "{}").expect("manifest");
    let at = |p: &str| run.join(p).to_string_lossy().into_owned();
    let hits = [
        (at("scrub-artefacts/ledger/streams/agent-x.jsonl"), "m1"),
        (at("ledger-older.db"), "m2"),
        (at("scrub-artefacts/doctor.json"), "m3"),
        (at("security/steps.jsonl"), "m4"),
        (at("ledger.txt"), "m5"),
    ];
    let text: String = hits
        .iter()
        .map(|(f, m)| [f, ":", m, "\n"].concat())
        .collect();
    let split = split_hits(&text, &run);
    let _ = std::fs::remove_dir_all(&run);
    let want = [("artefacts", "m3\nm4\nm5\n"), ("ledger", "m1\nm2\n")];
    assert_eq!(split, want.map(|(p, m)| (p, m.to_owned())));
}

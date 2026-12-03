//! The security suite's escape-test daemon and the release e2e gate (task M20a, the coordinator's
//! decision on #212, issuecomment-6978125541): `fortd.escape` is the one alternate binary
//! `e2e-result` accepts besides the ops suite's synthetic builds, only for
//! `tru_003_probe_detects_escape`, recorded as a test build; and no shipped `fortd` may carry it.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::format_collect,
    clippy::indexing_slicing
)]

mod release_support;

use std::fs;
use std::path::PathBuf;

use release_support::{
    Fake, checkout, dist, elf, gates, key, manifest, scratch, shipped_supervisor, write,
};
use xtask::release::assemble;
use xtask::release::e2e_result::{ESCAPE_STEP, check};
use xtask::release::exec::Call;
use xtask::release::sums::sha256_hex;
use xtask::release::verify::{self, Opts};
use xtask::report::Finding;

const CFG: &str = "test_probe_escape";

fn messages(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

/// A fixture checkout and its `dist/x86_64`, and the shipped fortd's sha256.
struct World {
    dir: PathBuf,
    root: PathBuf,
    arch: PathBuf,
    fortd: String,
    toml: String,
    /// The sha256 of the escape build, as `cargo xtask e2e` records it when it stages the build.
    escape: String,
}

impl World {
    fn new(name: &str) -> Self {
        let dir = scratch(name);
        let text = manifest(&key(1));
        let root = checkout(&dir, &text);
        let arch = dist(&dir, &text).join("x86_64");
        let sha = |f: &str| sha256_hex(&fs::read(arch.join(f)).unwrap());
        let (fortd, toml) = (sha("fortd"), sha("release.toml"));
        let escape = sha256_hex(b"fortd built with the escape cfg");
        Self {
            dir,
            root,
            arch,
            fortd,
            toml,
            escape,
        }
    }

    /// A run folder `sub` of `suite` whose steps are the given `steps.jsonl` lines (`name`, then
    /// the rest of the record); `staged` writes the escape build's sha256 record into the run
    /// folder (`escape-build.sha256`, which outlives the binary itself).
    fn run(&self, sub: &str, suite: &str, steps: &[(&str, String)], staged: bool) -> PathBuf {
        let run = self.dir.join(sub);
        let summary = format!(
            "{{\"suite\":\"{suite}\",\"passed\":true,\"complete\":true,\"unexpected_connections\":0,\"unexpected_names\":0}}"
        );
        write(&run, "summary.json", &summary);
        let names: Vec<String> = steps.iter().map(|(n, _)| format!("\"{n}\"")).collect();
        let plan = format!("{{\"steps\":[{}]}}", names.join(","));
        write(&run, &format!("{suite}/plan.json"), &plan);
        let images = format!(
            "{{\"images\":{{}},\"supervisor_derived\":false,\"supervisor_image\":\"{}\",\"manifest_rewritten\":false,\"release_toml_sha256\":\"{}\"}}",
            shipped_supervisor(&self.arch),
            self.toml
        );
        write(&run, "images.json", &images);
        let lines: String = steps
            .iter()
            .map(|(n, rest)| format!("{{\"name\":\"{n}\",\"result\":\"passed\",{rest}}}\n"))
            .collect();
        write(&run, &format!("{suite}/steps.jsonl"), &lines);
        if staged {
            write(&run, "escape-build.sha256", &format!("{}\n", self.escape));
        }
        run
    }

    /// A step that ran the shipped fortd.
    fn shipped(&self) -> String {
        format!(
            "\"binary\":\"shipped\",\"fortd_sha256_start\":\"{0}\",\"fortd_sha256_end\":\"{0}\"",
            self.fortd
        )
    }

    /// A step recorded as the escape test build: the cfg, the build's sha256, and the shipped
    /// fortd back in place at the step's start and end (the test undoes its swap).
    fn escape_record(&self, cfg: &str, sha: &str) -> String {
        format!(
            "\"binary\":\"escape-test\",\"cfg\":\"{cfg}\",\"escape_sha256\":\"{sha}\",\"fortd_sha256_start\":\"{0}\",\"fortd_sha256_end\":\"{0}\"",
            self.fortd
        )
    }

    fn found(&self, run: &std::path::Path, code: i32) -> String {
        messages(&check(&self.root, run, &self.arch, code).unwrap().0)
    }
}

#[test]
fn release_escape_build_only_for_tru_003() {
    // contract: TRU-003
    let w = World::new("escape-positive");
    let steps = [
        ("prv_001", w.shipped()),
        (ESCAPE_STEP, w.escape_record(CFG, &w.escape)),
    ];
    let run = w.run("good", "security", &steps, true);
    let (found, gate) = check(&w.root, &run, &w.arch, 0).unwrap();
    assert_eq!(messages(&found), "");
    let gate = gate.expect("the security run counts as the release gate");
    assert_eq!(gate.suite, "security");
    assert_eq!(
        gate.fortd_sha256, w.fortd,
        "the gate names the shipped fortd, not the test build"
    );
}

#[test]
fn release_escape_build_on_another_step_fails() {
    // contract: TRU-003
    let w = World::new("escape-other-step");
    let record = w.escape_record(CFG, &w.escape);
    // The escape record on any other security step.
    let steps = [("prv_001", record.clone()), (ESCAPE_STEP, w.shipped())];
    let run = w.run("other-step", "security", &steps, true);
    let found = w.found(&run, 0);
    assert!(
        found.contains("prv_001") && found.contains(ESCAPE_STEP),
        "{found}"
    );
    assert!(check(&w.root, &run, &w.arch, 0).unwrap().1.is_none());
    // The escape step's own name on another suite.
    for suite in ["enforcement", "control", "ops"] {
        let steps = [(ESCAPE_STEP, record.clone())];
        let found = w.found(&w.run(suite, suite, &steps, true), 0);
        assert!(found.contains(ESCAPE_STEP), "{suite}: {found}");
    }
}

#[test]
fn release_unrecorded_alternate_binary_fails() {
    // contract: TRU-003
    let w = World::new("escape-unrecorded");
    let escape_step = |rest: String| [(ESCAPE_STEP, rest)];
    // A step that ran some other fortd, recorded as neither shipped nor a test build.
    let other = "\"binary\":\"unknown\",\"fortd_sha256_start\":\"00\",\"fortd_sha256_end\":\"00\"";
    let run = w.run("unknown", "security", &escape_step(other.to_owned()), true);
    assert!(w.found(&run, 0).contains("not the shipped binary"));
    // A shipped record whose sha256 is not dist's.
    let lying = "\"binary\":\"shipped\",\"fortd_sha256_start\":\"00\",\"fortd_sha256_end\":\"00\"";
    let run = w.run("lying", "security", &escape_step(lying.to_owned()), true);
    assert!(w.found(&run, 0).contains("other than dist"));
    // An escape record whose sha256 is not the one recorded at staging, or is the shipped one.
    let wrong = w.escape_record(CFG, &"ab".repeat(32));
    let run = w.run("wrong-sha", "security", &escape_step(wrong), true);
    assert!(w.found(&run, 0).contains("recorded when the run staged it"));
    let same = w.escape_record(CFG, &w.fortd);
    let run = w.run("shipped-sha", "security", &escape_step(same), true);
    assert!(!w.found(&run, 0).is_empty());
    // No staging record to match: the step and the security run are both refused. A record that
    // can't be read, or isn't one sha256 line, refuses the run outright (ENF-011).
    let ok = w.escape_record(CFG, &w.escape);
    let run = w.run("unstaged", "security", &escape_step(ok.clone()), false);
    let found = w.found(&run, 0);
    assert!(found.contains("recorded when the run staged it"), "{found}");
    assert!(found.contains("recorded no escape build sha256"), "{found}");
    let upper = w.escape.to_uppercase();
    for bad in ["", "not a sha256\n", upper.as_str()] {
        let run = w.run("bad-record", "security", &escape_step(ok.clone()), false);
        write(&run, "escape-build.sha256", bad);
        assert!(check(&w.root, &run, &w.arch, 0).is_err(), "{bad:?}");
    }
    let run = w.run("dir-record", "security", &escape_step(ok.clone()), false);
    fs::create_dir_all(run.join("escape-build.sha256")).unwrap();
    assert!(check(&w.root, &run, &w.arch, 0).is_err());
    // A record that names no, or another, cfg.
    for cfg in ["", "other_cfg"] {
        let run = w.run(
            &format!("cfg-{cfg}"),
            "security",
            &escape_step(w.escape_record(cfg, &w.escape)),
            true,
        );
        assert!(w.found(&run, 0).contains(CFG), "cfg {cfg:?}");
    }
    // The test did not put the shipped fortd back: the install is not the one under test.
    let left = format!(
        "\"binary\":\"escape-test\",\"cfg\":\"{CFG}\",\"escape_sha256\":\"{}\",\"fortd_sha256_start\":\"{}\",\"fortd_sha256_end\":\"{}\"",
        w.escape, w.fortd, w.escape
    );
    let run = w.run("left", "security", &escape_step(left), true);
    assert!(w.found(&run, 0).contains("put back"));
}

#[test]
fn release_tarball_with_escape_cfg_fails() {
    // contract: TRU-003
    let w = World::new("escape-tarball");
    // The security run counts, with its one escape step...
    let steps = [(ESCAPE_STEP, w.escape_record(CFG, &w.escape))];
    let run = w.run("run", "security", &steps, true);
    assert!(check(&w.root, &run, &w.arch, 0).unwrap().1.is_some());
    // ...and a release whose fortd carries the escape cfg is still refused by `verify`.
    let text = manifest(&key(1));
    let d = dist(&w.dir.join("rel"), &text);
    let mut payload = text.as_bytes().to_vec();
    payload.extend_from_slice(b"FORTD_TEST_PROBE_ESCAPE_TARGET");
    fs::write(d.join("aarch64/fortd"), elf(183, false, 0, &payload)).unwrap();
    gates(&d, &text, false);
    let fake = Fake::default();
    let out = w.dir.join("release");
    let built = checkout(&w.dir.join("built"), &text);
    assemble::assemble(
        &|c: &Call| fake.run(c),
        &built,
        "v0.0.0-rc",
        &d,
        &out,
        "linux",
    )
    .unwrap();
    let root = checkout(&w.dir.join("rel"), &text);
    let opts = Opts {
        unsigned: true,
        ..Opts::default()
    };
    let found = messages(&verify::verify(&|c: &Call| fake.run(c), &root, &out, &opts).unwrap());
    assert!(
        found.contains("fortd") && found.contains("FORTD_TEST_PROBE_ESCAPE_TARGET"),
        "{found}"
    );
}

//! The e2e release gate, the Vertex hold, the probe image check and `preflight`'s outputs, over
//! fixture run folders and a fake runner (task M20a).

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
use std::path::{Path, PathBuf};

use release_support::{
    Fake, checkout, dist, gates, key, manifest, scratch, security_escape_record,
    shipped_supervisor, write,
};
use xtask::release::e2e_result::{
    ICP_BLOCKED, ICP_STEP, NO_FORTD_STEP, SYNTHETIC_STEPS, VERTEX_STEP, check,
};
use xtask::release::exec::{Call, Ran};
use xtask::release::sums::sha256_hex;
use xtask::release::{assemble, notes, outputs, probe};
use xtask::report::{Finding, Result};

fn messages(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

const CLEAN: &str = ",\"manifest_rewritten\":false";

/// A fixture checkout, its `dist/x86_64`, and the shipped fortd's and release.toml's sha256.
struct World {
    dir: PathBuf,
    root: PathBuf,
    arch: PathBuf,
    fortd: String,
    toml: String,
}

impl World {
    fn new(name: &str) -> Self {
        let dir = scratch(name);
        let text = manifest(&key(1));
        let root = checkout(&dir, &text);
        let arch = dist(&dir, &text).join("x86_64");
        let sha = |f: &str| sha256_hex(&fs::read(arch.join(f)).unwrap());
        let (fortd, toml) = (sha("fortd"), sha("release.toml"));
        Self {
            dir,
            root,
            arch,
            fortd,
            toml,
        }
    }

    /// A run folder `sub`: `images.json`'s extra fields, and `(step, result, binary)` records.
    fn run(&self, sub: &str, suite: &str, images: &str, steps: &[(&str, &str, &str)]) -> PathBuf {
        self.run_as(sub, suite, images, steps, (&self.fortd, &self.toml))
    }

    fn run_as(
        &self,
        sub: &str,
        suite: &str,
        images: &str,
        steps: &[(&str, &str, &str)],
        (fortd, toml): (&str, &str),
    ) -> PathBuf {
        let run = self.dir.join(sub);
        // As the harness writes it: the security suite accepts threat 37 itself and passes, and
        // the finish step was clean.
        let passed = steps.iter().all(|(n, r, _)| {
            *r == "passed" || (suite == "security" && *n == ICP_STEP && *r == ICP_BLOCKED)
        });
        // Outside security, a blocked step is the suite's only failure.
        let blocked_only = suite != "security" && !passed;
        let summary = format!(
            "{{\"suite\":\"{suite}\",\"passed\":{passed},\"complete\":true,\"finish_clean\":true,\"blocked_only\":{blocked_only},\"unexpected_connections\":0,\"unexpected_names\":0}}"
        );
        write(&run, "summary.json", &summary);
        let names: Vec<String> = steps.iter().map(|(n, _, _)| format!("\"{n}\"")).collect();
        write(
            &run,
            &format!("{suite}/plan.json"),
            &format!("{{\"steps\":[{}]}}", names.join(",")),
        );
        write(
            &run,
            "images.json",
            &format!(
                "{{\"images\":{{}},\"supervisor_derived\":false,\"supervisor_image\":\"{pin}\",\"release_toml_sha256\":\"{toml}\"{images}}}",
                pin = shipped_supervisor(&self.arch)
            ),
        );
        let lines: String = steps
            .iter()
            .map(|(n, r, b)| {
                let s = if *b == "shipped" { fortd } else { "00" };
                format!("{{\"name\":\"{n}\",\"result\":\"{r}\",\"binary\":\"{b}\",\"fortd_sha256_start\":\"{s}\",\"fortd_sha256_end\":\"{s}\"}}\n")
            })
            .collect();
        write(&run, &format!("{suite}/steps.jsonl"), &lines);
        security_escape_record(&run, suite);
        run
    }

    /// `e2e-result`'s findings for `run` with the suite's exit `code`.
    fn found(&self, run: &Path, code: i32) -> String {
        messages(&check(&self.root, run, &self.arch, code).unwrap().0)
    }
}

const OK: [(&str, &str, &str); 1] = [("step_a", "passed", "shipped")];

#[test]
fn release_rejects_rewritten_manifest_e2e() {
    let w = World::new("e2e-rewritten");
    let good = w.run("good", "control", CLEAN, &OK);
    let (found, gate) = check(&w.root, &good, &w.arch, 0).unwrap();
    assert_eq!(messages(&found), "");
    let gate = gate.unwrap();
    let fort = sha256_hex(&fs::read(w.arch.join("fort")).unwrap());
    assert_eq!(
        (gate.fort_sha256.as_str(), gate.fortd_sha256.as_str()),
        (fort.as_str(), w.fortd.as_str())
    );
    assert_eq!(
        (gate.suite.as_str(), gate.arch.as_str(), gate.vertex_blocked),
        ("control", "x86_64", false)
    );
    let rewritten = w.run("rewritten", "control", ",\"manifest_rewritten\":true", &OK);
    assert!(w.found(&rewritten, 0).contains("manifest_rewritten"));
    assert!(
        w.found(&w.run("no-key", "control", "", &OK), 0)
            .contains("manifest_rewritten")
    );
    let other_toml = w.run_as("toml", "control", CLEAN, &OK, (&w.fortd, &"ab".repeat(32)));
    assert!(w.found(&other_toml, 0).contains("release_toml_sha256"));
    assert!(check(&w.root, &rewritten, &w.arch, 0).unwrap().1.is_none());
    let other_fortd = w.run_as("fortd", "control", CLEAN, &OK, ("ff", &w.toml));
    assert!(w.found(&other_fortd, 0).contains("other than dist"));
    assert!(w.found(&good, 1).contains("exited 1"));
    fs::remove_file(good.join("images.json")).unwrap();
    assert!(
        check(&w.root, &good, &w.arch, 0).is_err(),
        "no images.json refuses"
    );
}

#[test]
fn release_synthetic_releases_only_two_ops_steps() {
    let w = World::new("e2e-synthetic");
    let images = ",\"manifest_rewritten\":false,\"synthetic_releases\":true";
    let mut steps = vec![("ops_001", "passed", "shipped")];
    steps.extend(
        SYNTHETIC_STEPS
            .iter()
            .map(|s| (*s, "passed", "synthetic-1")),
    );
    assert_eq!(w.found(&w.run("good", "ops", images, &steps), 0), "");
    let mut third = steps.clone();
    third.push(("ops_002", "passed", "synthetic-2"));
    let one = &steps[..2];
    for (n, (suite, steps)) in [("ops", &third[..]), ("ops", one), ("control", &steps[..])]
        .iter()
        .enumerate()
    {
        let found = w.found(&w.run(&n.to_string(), suite, images, steps), 0);
        assert!(found.contains("synthetic"), "{n}: {found}");
    }
    let unmarked = w.run("unmarked", "ops", CLEAN, &steps);
    assert!(w.found(&unmarked, 0).contains("not the shipped binary"));
}

/// SPA-714: only ops' tampered-tarball install may start with no fortd (`none`), and it must end
/// with exactly dist's fortd.
#[test]
fn release_only_ops_006_may_start_with_no_fortd() {
    let w = World::new("e2e-no-fortd");
    let (d, foreign) = (w.fortd.as_str(), "ab".repeat(32));
    let cases = [
        ("ops", NO_FORTD_STEP, "none", "", d, true),
        ("ops", NO_FORTD_STEP, "none", d, d, false),
        ("ops", NO_FORTD_STEP, "none", "", foreign.as_str(), false),
        ("ops", NO_FORTD_STEP, "none", "", "", false),
        ("ops", "ops_005_prereq_block", "none", "", d, false),
        ("control", NO_FORTD_STEP, "none", "", d, false),
        ("ops", NO_FORTD_STEP, "shipped", "", d, false),
    ];
    for (n, (suite, step, bin, start, end, ok)) in cases.into_iter().enumerate() {
        let run = w.run(&n.to_string(), suite, CLEAN, &[(step, "passed", bin)]);
        let line = format!(
            "{{\"name\":\"{step}\",\"result\":\"passed\",\"binary\":\"{bin}\",\"fortd_sha256_start\":\"{start}\",\"fortd_sha256_end\":\"{end}\"}}\n"
        );
        write(&run, &format!("{suite}/steps.jsonl"), &line);
        let found = w.found(&run, 0);
        assert_eq!(found.is_empty(), ok, "case {n}: {found}");
    }
}

#[test]
fn release_blocked_live_needs_named_decision() {
    let w = World::new("e2e-blocked");
    let blocked = w.run(
        "blocked",
        "control",
        CLEAN,
        &[("e2e_wipe_state_and_adopt", "blocked: [live]", "shipped")],
    );
    assert!(w.found(&blocked, 1).contains("blocked: [live]"));
    let allow = |step: &str, url: &str| {
        let entry =
            format!("[[allowed]]\nsuite = \"control\"\nstep = \"{step}\"\ndecision = \"{url}\"\n");
        write(&w.root, "release/allowed-blocked.toml", &entry);
    };
    let url = "https://github.com/spawningpool/fort/pull/216#issuecomment-1";
    allow("e2e_other", url);
    assert!(!w.found(&blocked, 1).is_empty(), "another step's decision");
    allow("e2e_wipe_state_and_adopt", "");
    assert!(
        check(&w.root, &blocked, &w.arch, 1).is_err(),
        "an entry with no URL refuses"
    );
    allow("e2e_wipe_state_and_adopt", url);
    assert_eq!(w.found(&blocked, 1), "");
    let li9 = w.run(
        "li9",
        "control",
        CLEAN,
        &[("x", "blocked: L-I9", "shipped")],
    );
    assert!(!w.found(&li9, 1).is_empty(), "L-I9 only on prv_008");
}

#[test]
fn release_security_threat_37_may_be_blocked_with_its_exact_reason() {
    // contract: ICP-002
    let w = World::new("e2e-threat-37");
    let ok = ("threat_01", "passed", "shipped");
    // Positive: the one blocked step, by name and reason, which the harness accepts itself: the
    // run counts with exit 0 and `passed: true`.
    let steps = [ok, (ICP_STEP, ICP_BLOCKED, "shipped")];
    let run = w.run("pos", "security", CLEAN, &steps);
    let (found, gate) = check(&w.root, &run, &w.arch, 0).unwrap();
    assert_eq!(messages(&found), "");
    assert_eq!(gate.unwrap().suite, "security");
    // Negative (#212 Fable final at ab8415dac): every step passed or accepted, but the finish
    // step failed (a dead DNS stub, a failed ledger export): `passed: false`, exit 1.
    let summary = fs::read_to_string(run.join("summary.json")).unwrap();
    let failed = summary
        .replace("\"passed\":true", "\"passed\":false")
        .replace("\"finish_clean\":true", "\"finish_clean\":false");
    write(&run, "summary.json", &failed);
    assert!(w.found(&run, 1).contains("security suite exited 1"));
    assert!(check(&w.root, &run, &w.arch, 1).unwrap().1.is_none());
    // Even with a clean finish recorded, a security exit 1 is a failure.
    write(&run, "summary.json", &summary);
    assert!(w.found(&run, 1).contains("security suite exited 1"));
    // Negative: another blocked security step, with the same reason or L-I9.
    for result in [ICP_BLOCKED, "blocked: L-I9"] {
        let steps = [ok, ("threat_02", result, "shipped")];
        let found = w.found(&w.run("other-step", "security", CLEAN, &steps), 1);
        assert!(found.contains("threat_02"), "{result}: {found}");
    }
    // Negative: threat 37 with any other reason, or with `passed` replaced by a failure.
    for result in [
        "blocked: not tested",
        "blocked: L-I9",
        "blocked: [live]",
        "failed",
    ] {
        let steps = [ok, (ICP_STEP, result, "shipped")];
        let run = w.run(&format!("reason-{result}"), "security", CLEAN, &steps);
        assert!(!w.found(&run, 1).is_empty(), "{result}");
        assert!(check(&w.root, &run, &w.arch, 1).unwrap().1.is_none());
    }
    // Negative: the same step and reason in another suite.
    let steps = [ok, (ICP_STEP, ICP_BLOCKED, "shipped")];
    let other = w.run("other-suite", "control", CLEAN, &steps);
    assert!(w.found(&other, 1).contains(ICP_STEP));
}

#[test]
fn release_threat_37_exception_is_the_suites() {
    // contract: ICP-002
    // The gate's one accepted blocked security step is M18d's: the same step name, and
    // `blocked: ` plus the exact reason the suite records and `cargo xtask e2e` accepts. A change
    // on either side fails here, not at release time.
    assert_eq!(ICP_STEP, fort_e2e::THREAT_37_STEP);
    let suite = format!("blocked: {}", fort_e2e::THREAT_37_BLOCKED);
    assert_eq!(ICP_BLOCKED, suite);
}

#[test]
fn release_vertex_held_back_while_l_i9_blocked() {
    let w = World::new("e2e-vertex");
    let steps = [
        (VERTEX_STEP, "blocked: L-I9", "shipped"),
        ("prv_001", "passed", "shipped"),
    ];
    let held = w.run("held", "enforcement", CLEAN, &steps);
    let (found, gate) = check(&w.root, &held, &w.arch, 1).unwrap();
    assert_eq!(messages(&found), "");
    assert!(gate.unwrap().vertex_blocked);
    let text = notes::render("0.0.0", true);
    assert!(text.contains("Google Vertex is not supported") && text.contains("L-I9"));
    assert!(
        !text.contains("- Google Vertex")
            && notes::render("0.0.0", false).contains("- Google Vertex")
    );
    assert_eq!(
        notes::check_vertex(&w.root, &notes::render("0.0.0", false), true)
            .unwrap()
            .len(),
        1
    );
    // assemble: a matrix listing Vertex refuses while it is held back, one omitting it passes.
    let fake = Fake::default();
    let d = w.arch.parent().unwrap();
    gates(d, &manifest(&key(1)), true);
    let assemble = |out: &str| {
        messages(
            &assemble::assemble(
                &|c: &Call| fake.run(c),
                &w.root,
                "v0.0.0-rc",
                d,
                &w.dir.join(out),
                "linux",
            )
            .unwrap(),
        )
    };
    write(
        &w.root,
        notes::SUPPORT_MATRIX,
        "| Google Vertex | supported |\n",
    );
    assert!(assemble("o1").contains("support-matrix"));
    write(
        &w.root,
        notes::SUPPORT_MATRIX,
        "| Google Vertex | not supported in 0.0.0 (L-I9) |\n",
    );
    assert_eq!(assemble("o2"), "");
    assert!(
        fs::read_to_string(w.dir.join("o2").join(notes::FILE))
            .unwrap()
            .contains("not supported")
    );
    fs::remove_file(d.join("gates/ops-aarch64.json")).unwrap();
    assert!(assemble("o3").contains("gates/ops-aarch64.json"));
}

/// Docker and git for the probe check: the index's `platforms`, each platform's revision label,
/// whether that revision is an ancestor, and whether `examples/probe/` is unchanged since.
fn docker(
    platforms: &'static str,
    labels: [&'static str; 2],
    ancestor: bool,
    same: bool,
) -> impl Fn(&Call) -> Result<Ran> {
    move |c: &Call| {
        let has = |a: &str| c.args.iter().any(|x| x == a);
        let label = |r: &str| {
            format!(
                "{{\"config\":{{\"Labels\":{{\"org.opencontainers.image.revision\":\"{r}\"}}}}}}"
            )
        };
        let entry = |p: &str| {
            p.split_once('/')
                .map(|(o, a)| {
                    format!("{{\"platform\":{{\"os\":\"{o}\",\"architecture\":\"{a}\"}}}}")
                })
                .unwrap()
        };
        let index: Vec<String> = platforms.split(',').map(entry).collect();
        let ok = |yes: bool| if yes { Ran::ok("") } else { Ran::failed("") };
        Ok(match () {
            () if has("--raw") => Ran::ok(format!("{{\"manifests\":[{}]}}", index.join(","))),
            () if has("--format") => Ran::ok(format!(
                "{{\"linux/amd64\":{},\"linux/arm64\":{}}}",
                label(labels[0]),
                label(labels[1])
            )),
            () if has("merge-base") => ok(ancestor),
            () => ok(same),
        })
    }
}

#[test]
fn release_probe_check_is_a_hard_gate() {
    let root = scratch("probe-check");
    let pinned = format!("FROM docker.io/library/python@sha256:{}\n", "a".repeat(64));
    write(&root, "examples/probe/Dockerfile", &pinned);
    let both = "linux/amd64,linux/arm64,unknown/unknown";
    let check = |d: &dyn Fn(&Call) -> Result<Ran>| {
        messages(&probe::check(&d, &root, "ghcr.io/x/p@sha256:1").unwrap())
    };
    assert_eq!(check(&docker(both, ["r1", "r1"], true, true)), "");
    assert!(check(&docker("linux/amd64", ["r1", "r1"], true, true)).contains("platforms"));
    assert!(
        check(&docker(
            "linux/amd64,linux/arm64,linux/s390x",
            ["r1", "r1"],
            true,
            true
        ))
        .contains("platforms")
    );
    assert!(check(&docker(both, ["r1", "r2"], true, true)).contains("revision"));
    assert!(check(&docker(both, ["r1", "r1"], false, true)).contains("ancestor"));
    assert!(check(&docker(both, ["r1", "r1"], true, false)).contains("examples/probe/ changed"));
    write(
        &root,
        "examples/probe/Dockerfile",
        "FROM python:3.12-slim\n",
    );
    assert!(check(&docker(both, ["r1", "r1"], true, true)).contains("python:3.12-slim"));
    let failing = |_: &Call| Ok(Ran::failed("unauthorized"));
    assert!(probe::check(&failing, &root, "ghcr.io/x/p@sha256:1").is_err());
}

#[test]
fn release_preflight_outputs_rc_and_previous() {
    let tags = |_: &Call| Ok(Ran::ok("v0.1.0\nv0.2.0-rc\nv0.1.1\n"));
    let root = Path::new("/checkout");
    assert_eq!(
        outputs(&tags, root, "v0.2.0-rc.2").unwrap(),
        "rc=true\nprevious=v0.1.1\n"
    );
    assert_eq!(
        outputs(&tags, root, "v0.1.0").unwrap(),
        "rc=false\nprevious=\n"
    );
    assert!(outputs(&tags, root, "0.1.0").is_err());
}

#[test]
fn release_e2e_exit_1_is_only_the_blocked_steps() {
    let w = World::new("e2e-exit-1");
    let vertex = [(VERTEX_STEP, "blocked: L-I9", "shipped")];
    let only_blocked = w.run("only-blocked", "enforcement", CLEAN, &vertex);
    assert_eq!(w.found(&only_blocked, 1), "");
    // The same run whose finish step failed, or that records no finish result: its exit 1 is
    // not the blocked step's (#212 Fable final at ab8415dac).
    let summary = fs::read_to_string(only_blocked.join("summary.json")).unwrap();
    for finish in ["\"finish_clean\":false,", ""] {
        write(
            &only_blocked,
            "summary.json",
            &summary.replace("\"finish_clean\":true,", finish),
        );
        let found = w.found(&only_blocked, 1);
        assert!(
            found.contains("its finish step failed"),
            "{finish}: {found}"
        );
    }
    // A failed restore, or a crash after every step was recorded (#212 Fable final at
    // 8526731b5): the harness records no `blocked_only`, and the gate refuses.
    for only in ["\"blocked_only\":false,", ""] {
        let changed = summary.replace("\"blocked_only\":true,", only);
        write(&only_blocked, "summary.json", &changed);
        let found = w.found(&only_blocked, 1);
        assert!(found.contains("not its only failure"), "{only}: {found}");
    }
    write(&only_blocked, "summary.json", &summary);
    assert_eq!(w.found(&only_blocked, 1), "");
}

#[test]
fn release_e2e_needs_a_complete_run() {
    let w = World::new("e2e-complete");
    let vertex = [(VERTEX_STEP, "blocked: L-I9", "shipped")];
    let only_blocked = w.run("only-blocked", "enforcement", CLEAN, &vertex);
    assert_eq!(
        w.found(&only_blocked, 1),
        "",
        "a complete run whose one step is the accepted block"
    );
    // The aborted run of the review: only the blocked step recorded, the rest never ran.
    let plan = format!("{{\"steps\":[\"{VERTEX_STEP}\",\"prv_001\",\"prv_002\"]}}");
    write(&only_blocked, "enforcement/plan.json", &plan);
    let found = w.found(&only_blocked, 1);
    assert!(
        found.contains("prv_001 was planned but never recorded") && found.contains("prv_002"),
        "{found}"
    );
    for code in [137, 2, 101, -1] {
        let run = w.run(&format!("code{code}"), "enforcement", CLEAN, &vertex);
        assert!(
            w.found(&run, code).contains(&format!("exited {code}")),
            "{code}"
        );
    }
    let unfinished = w.run("unfinished", "control", CLEAN, &OK);
    let summary = std::fs::read_to_string(unfinished.join("summary.json")).unwrap();
    write(
        &unfinished,
        "summary.json",
        &summary.replace("\"complete\":true", "\"complete\":false"),
    );
    assert!(w.found(&unfinished, 0).contains("did not run to its end"));
    write(
        &unfinished,
        "summary.json",
        &summary.replace("\"passed\":true", "\"passed\":false"),
    );
    assert!(w.found(&unfinished, 0).contains("exited 0 without passing"));
    // No summary at all (a killed run, or a failed copy-back from the VM) is never complete.
    fs::remove_file(unfinished.join("summary.json")).unwrap();
    let err = check(&w.root, &unfinished, &w.arch, 0)
        .unwrap_err()
        .to_string();
    assert!(err.contains("summary.json is missing"), "{err}");
    let twice = w.run("twice", "control", CLEAN, &[OK[0], OK[0]]);
    assert!(w.found(&twice, 0).contains("twice"));
    let extra = w.run(
        "extra",
        "control",
        CLEAN,
        &[OK[0], ("step_b", "passed", "shipped")],
    );
    write(&extra, "control/plan.json", "{\"steps\":[\"step_a\"]}");
    assert!(w.found(&extra, 0).contains("step_b is unplanned"));
    fs::remove_file(extra.join("control/plan.json")).unwrap();
    assert!(
        check(&w.root, &extra, &w.arch, 0).is_err(),
        "no plan.json refuses"
    );
    let unknown = w.run("unknown", "smoke", CLEAN, &OK);
    assert!(
        check(&w.root, &unknown, &w.arch, 0).is_err(),
        "not a release suite"
    );
}

//! The supervisor image a run may use besides the manifest's (SPA-612): the pinned one plus the
//! fake model server's test CA in its trust bundle, recorded in `images.json`. `e2e-result`
//! accepts exactly that, in the suites that run a fake model server, and fails any other
//! supervisor image.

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

use release_support::{checkout, dist, key, manifest, scratch, security_escape_record, write};
use xtask::release::e2e_result::{CA_BUNDLE, SUPERVISOR_SUITES, check};
use xtask::release::sums::sha256_hex;
use xtask::report::Finding;

const DERIVED: &str = "sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

fn messages(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

struct World {
    dir: PathBuf,
    root: PathBuf,
    arch: PathBuf,
    fortd: String,
    toml: String,
    /// The supervisor image the shipped `release.toml` pins.
    base: String,
}

impl World {
    fn new(name: &str) -> Self {
        let dir = scratch(name);
        let text = manifest(&key(1));
        let root = checkout(&dir, &text);
        let arch = dist(&dir, &text).join("x86_64");
        let sha = |f: &str| sha256_hex(&fs::read(arch.join(f)).unwrap());
        let shipped: toml::Table =
            toml::from_str(&fs::read_to_string(arch.join("release.toml")).unwrap()).unwrap();
        let base = shipped["openshell"]["images"]["supervisor"]
            .as_str()
            .unwrap()
            .to_owned();
        Self {
            fortd: sha("fortd"),
            toml: sha("release.toml"),
            dir,
            root,
            arch,
            base,
        }
    }

    /// A run of `suite` with one passing step and the given `images.json` extras.
    fn run(&self, sub: &str, suite: &str, images_extra: &str) -> PathBuf {
        let run = self.dir.join(sub);
        let summary = format!(
            "{{\"suite\":\"{suite}\",\"passed\":true,\"complete\":true,\"unexpected_connections\":0,\"unexpected_names\":0}}"
        );
        write(&run, "summary.json", &summary);
        write(
            &run,
            &format!("{suite}/plan.json"),
            "{\"steps\":[\"step_a\"]}",
        );
        let line = format!(
            "{{\"name\":\"step_a\",\"result\":\"passed\",\"binary\":\"shipped\",\"fortd_sha256_start\":\"{0}\",\"fortd_sha256_end\":\"{0}\"}}\n",
            self.fortd
        );
        write(&run, &format!("{suite}/steps.jsonl"), &line);
        let images = format!(
            "{{\"manifest_rewritten\":false,\"release_toml_sha256\":\"{}\"{images_extra}}}",
            self.toml
        );
        write(&run, "images.json", &images);
        security_escape_record(&run, suite);
        run
    }

    /// The `images.json` extras of a plain run: nothing derived, the shipped supervisor ran.
    fn plain(&self) -> String {
        format!(
            ",\"supervisor_derived\":false,\"supervisor_image\":\"{}\"",
            self.base
        )
    }

    /// The `images.json` extras for a derived supervisor that passed xtask's layer check, as #407
    /// writes them; `edit` changes the extras (a JSON object) before they are written.
    fn record_with(
        base: &str,
        derived: &str,
        local: &str,
        edit: impl Fn(&mut serde_json::Value),
    ) -> String {
        let mut extras = serde_json::json!({
            "images": {"supervisor": local},
            "supervisor_derived": true,
            "supervisor_image": format!("localhost/fort-e2e/supervisor@{derived}"),
            "supervisor_base": base,
            "ca_layer": true,
            "supervisor_proof": {
                "derived": derived,
                "image": format!("localhost/fort-e2e/supervisor@{derived}"),
                "base_layers": 3,
                "derived_layers": 4,
                "extra_layer": format!("sha256:{}", "ab".repeat(32)),
                "extra_layer_files": [CA_BUNDLE],
            },
        });
        edit(&mut extras);
        let text = extras.to_string();
        // The members of the object, to splice into images.json after its own.
        format!(",{}", &text[1..text.len() - 1])
    }

    fn found(&self, run: &Path) -> String {
        messages(&check(&self.root, run, &self.arch, 0).unwrap().0)
    }
}

#[test]
fn release_derived_supervisor_pinned_plus_ca_layer_only() {
    // contract: SEC-009 (the release e2e gate accepts exactly one supervisor image besides the
    // manifest's, and records it)
    let w = World::new("sup-positive");
    // SPA-681 (coordinator decision #6 on #432): control and ops run on it too since #216.
    for suite in SUPERVISOR_SUITES {
        let extra = World::record_with(&w.base, DERIVED, DERIVED, |_| {});
        let run = w.run(suite, suite, &extra);
        let (found, gate) = check(&w.root, &run, &w.arch, 0).unwrap();
        assert_eq!(messages(&found), "", "{suite}");
        assert_eq!(gate.unwrap().supervisor_derived.as_deref(), Some(DERIVED));
    }
    // A run that derived nothing says so, and the supervisor that ran is the manifest's pin.
    let plain = w.run("plain", "enforcement", &w.plain());
    let (found, gate) = check(&w.root, &plain, &w.arch, 0).unwrap();
    assert_eq!(messages(&found), "");
    assert_eq!(gate.unwrap().supervisor_derived, None);
}

#[test]
fn release_any_other_supervisor_image_fails() {
    // contract: SEC-009
    let w = World::new("sup-negative");
    let other_base = "ghcr.io/nvidia/openshell/supervisor@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let same_digest = w.base.split_once('@').unwrap().1.to_owned();
    let rec =
        |edit: fn(&mut serde_json::Value)| World::record_with(&w.base, DERIVED, DERIVED, edit);
    let cases: Vec<(&str, &str, String, &str)> = vec![
        ("a base that is not the shipped one", "enforcement", World::record_with(other_base, DERIVED, DERIVED, |_| {}), "supervisor_base is not the supervisor image"),
        ("derived is the base", "enforcement", World::record_with(&w.base, &same_digest, &same_digest, |_| {}), "no test CA layer"),
        ("not a digest", "enforcement", World::record_with(&w.base, "latest", "latest", |_| {}), "not a sha256 digest"),
        ("no CA layer claimed", "enforcement", rec(|r| r["ca_layer"] = false.into()), "ca_layer must be true"),
        ("another field in the proof", "enforcement", rec(|r| r["supervisor_proof"]["patched"] = true.into()), "supervisor_proof must be exactly"),
        ("the saved image is not the derived one", "enforcement", World::record_with(&w.base, DERIVED, &same_digest, |_| {}), "images.supervisor"),
        ("two layers added", "enforcement", rec(|r| r["supervisor_proof"]["derived_layers"] = 5.into()), "base_layers + 1"),
        ("no layers counted", "enforcement", rec(|r| { r["supervisor_proof"]["base_layers"] = 0.into(); r["supervisor_proof"]["derived_layers"] = 1.into(); }), "base_layers + 1"),
        ("another file in the layer", "enforcement", rec(|r| r["supervisor_proof"]["extra_layer_files"] = serde_json::json!([CA_BUNDLE, "usr/bin/supervisor"])), "only the system CA bundle"),
        ("another file instead of the bundle", "enforcement", rec(|r| r["supervisor_proof"]["extra_layer_files"] = serde_json::json!(["usr/bin/supervisor"])), "only the system CA bundle"),
        ("the image is pinned to another digest", "enforcement", rec(|r| r["supervisor_proof"]["image"] = "fort-e2e/supervisor@sha256:0000".into()), "image is not pinned"),
        ("derived with no proof", "enforcement", rec(|r| { r.as_object_mut().unwrap().remove("supervisor_proof"); }), "supervisor_proof"),
        ("no record at all", "enforcement", String::new(), "supervisor_derived is missing"),
        ("false, with a local supervisor recorded", "enforcement", ",\"supervisor_derived\":false,\"images\":{\"supervisor\":\"sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\"}".to_owned(), "supervisor_derived is false"),
    ];
    for (n, (what, suite, extra, expect)) in cases.iter().enumerate() {
        // Every broken proof fails in each suite that may use the derived image (SPA-681).
        let suites: Vec<&str> = if *suite == "enforcement" {
            SUPERVISOR_SUITES.to_vec()
        } else {
            vec![*suite]
        };
        for s in suites {
            let run = w.run(&format!("{n}-{s}"), s, extra);
            let found = w.found(&run);
            assert!(found.contains(expect), "{what} ({s}): {found}");
            assert!(
                check(&w.root, &run, &w.arch, 0).unwrap().1.is_none(),
                "{what} ({s}): no gate"
            );
        }
    }
}

#[test]
fn release_derived_supervisor_only_in_the_release_suites() {
    // contract: SEC-009
    // The list is exactly the release suites (SPA-681, coordinator decision #6 on #432), and a
    // run of any other suite, with a valid derived record, is refused before any gate.
    let mut listed = SUPERVISOR_SUITES.to_vec();
    let mut release = xtask::release::workflow::SUITES.to_vec();
    listed.sort_unstable();
    release.sort_unstable();
    assert_eq!(listed, release);
    let w = World::new("sup-outside");
    let extra = World::record_with(&w.base, DERIVED, DERIVED, |_| {});
    let run = w.run("smoke", "smoke", &extra);
    let err = check(&w.root, &run, &w.arch, 0).unwrap_err().to_string();
    assert!(err.contains("names no release suite"), "{err}");
}

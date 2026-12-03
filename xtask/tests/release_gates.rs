//! The release gates `release.yml` must keep (ENF-009, API-003), the live check of every pinned
//! artefact with a fake fetcher and a fake Docker, and the `fort up --dry-run` resolution check.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod release_support;

use std::cell::RefCell;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use release_support::{PROBE, key, manifest, scratch};
use sha2::{Digest, Sha256};
use xtask::release::exec::{Call, Ran};
use xtask::release::live::{self, Fetch};
use xtask::release::{tags, workflow};
use xtask::report::{Finding, Result};

fn messages(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

/// The real `.github/workflows/release.yml`.
fn release_yml() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/release.yml");
    fs::read_to_string(path).unwrap()
}

/// Each `(from, to, gate)`: `release.yml` with `from` changed to `to` fails naming `gate`.
fn refuses(cases: &[(&str, &str, &str)]) {
    let yml = release_yml();
    for (from, to, gate) in cases {
        assert!(yml.contains(from), "{from}");
        let errors = workflow::check_gates(&yml.replace(from, to));
        assert!(
            errors.iter().any(|e| e.contains(gate)),
            "{from}: {errors:?}"
        );
    }
}

#[test]
fn enf_009_release_blocks_on_bench() {
    // contract: ENF-009
    assert_eq!(workflow::check_gates(&release_yml()), Vec::<String>::new());
    refuses(&[
        ("buf, bench, bench-musl", "buf, bench-musl", "bench"),
        ("      enforce: true\n", "", "enforce"),
        (
            "FORT_BENCH_ENFORCE: \"1\"",
            "FORT_BENCH_ENFORCE: \"0\"",
            "bench-musl",
        ),
        ("ops, security", "ops", "e2e"),
        (
            "      - run: cargo xtask release publish --tag \"$TAG\"\n",
            "",
            "publish",
        ),
        (
            "      - run: cargo xtask release publish --tag \"$TAG\"\n",
            "      - run: gh release edit \"$TAG\" --draft=false\n",
            "publish",
        ),
        ("          name: assembled-sums\n", "", "assembled-sums"),
    ]);
    assert!(!workflow::check_gates("name: x\n").is_empty());
}

#[test]
fn the_dry_run_installs_this_runs_assembly_and_keeps_its_exit_status() {
    // #212 Fable final at 8f6292130: a draft is hidden from the job's read-only token, and
    // `| tee` would hide the dry run's own failure.
    let fetch = "      - run: gh run download \"${GITHUB_RUN_ID}\" -n assembled-release -D rel\n";
    let dry = "          sudo ./fort-install/fort up --dry-run --yes --no-console | tee up.txt\n";
    refuses(&[
        (
            "          name: assembled-release\n",
            "",
            "assembled-release",
        ),
        (
            fetch,
            "      - run: gh release download \"$TAG\" -D rel\n",
            "dry-run-install",
        ),
        (fetch, "", "dry-run-install"),
        (
            "      contents: read\n      packages: read\n    steps:",
            "      contents: write\n      packages: read\n    steps:",
            "dry-run-install",
        ),
        ("          set -o pipefail\n", "", "pipefail"),
        (
            "        run: |\n          set -o pipefail\n          sudo ./fort-install/fort up --dry-run --yes --no-console | tee up.txt\n",
            "        run: sudo ./fort-install/fort up --dry-run --yes --no-console | tee up.txt\n",
            "pipefail",
        ),
        (dry, "", "pipefail"),
    ]);
    // A one-line step never borrows an earlier step's `set -o pipefail`.
    let yml = release_yml().replace(
        "      - name: The dry run, failing on its own exit status, not tee's\n        run: |\n          set -o pipefail\n          sudo ./fort-install/fort up --dry-run --yes --no-console | tee up.txt\n",
        "      - run: |\n          set -o pipefail\n          true\n      - run: sudo ./fort-install/fort up --dry-run --yes --no-console | tee up.txt\n",
    );
    assert!(
        workflow::check_gates(&yml)
            .iter()
            .any(|e| e.contains("pipefail"))
    );
    // Inline, on the same line, is enough.
    let yml = release_yml().replace(
        "        run: |\n          set -o pipefail\n          sudo ./fort-install/fort up --dry-run --yes --no-console | tee up.txt\n",
        "        run: set -o pipefail; sudo ./fort-install/fort up --dry-run --yes --no-console | tee up.txt\n",
    );
    assert_eq!(workflow::check_gates(&yml), Vec::<String>::new());
}

#[test]
fn the_dry_run_checks_the_private_probe_path_and_probe_jobs_need_a_pushed_tag() {
    // #212 Fable final at ab8415dac: plan decision 2a's pre-pull on an empty image cache, and
    // no probe push from a dispatch.
    refuses(&[
        ("      packages: read\n", "", "probe"),
        // The tamper check is never a no-op (#212 Fable final at 8526731b5).
        ("d[100] ^= 0xFF", "d[100] = 0x78", "tamper check"),
        (
            "          if cmp -s \"$f\" \"rel/$(basename \"$f\")\"; then echo \"the archive was not changed\"; exit 1; fi\n",
            "",
            "tamper check",
        ),
        (
            "docker image ls -q \"$PROBE\" | xargs -r docker image rm -f",
            "true",
            "probe",
        ),
        (
            " --dir \"$PWD/fort-install\" --probe-login",
            " --dir \"$PWD/fort-install\"",
            "probe",
        ),
        (
            "          docker image inspect \"$pin\" > /dev/null\n",
            "",
            "probe",
        ),
        (
            "    if: github.event_name == 'push' && github.ref_type == 'tag' && startsWith(github.ref_name, 'probe-')\n",
            "    if: startsWith(github.ref_name, 'probe-')\n",
            "probe-build",
        ),
    ]);
}

#[test]
fn the_jobs_use_the_hosted_runner_as_e2e_yml_and_buf_yml_do() {
    // #212 Fable final at 3651b48e0: each of these fails closed on a real runner.
    refuses(&[
        (
            "          rustup toolchain install\n",
            "",
            "rustup toolchain install",
        ),
        (
            "          sudo sed -i '/^XDG_CONFIG_HOME=/d' /etc/environment\n",
            "",
            "stock Ubuntu host",
        ),
        (
            "            echo \"127.0.1.1 $h\" | sudo tee -a /etc/hosts\n",
            "",
            "stock Ubuntu host",
        ),
        (
            "./target/debug/xtask release e2e-result",
            "cargo xtask release e2e-result",
            "after a root cargo run",
        ),
        (
            "sudo curl -sSfL -o /usr/local/bin/buf",
            "curl -sSfL -o /usr/local/bin/buf",
            "without sudo",
        ),
        (
            "sudo chmod +x /usr/local/bin/buf",
            "chmod +x /usr/local/bin/buf",
            "without sudo",
        ),
    ]);
}

#[test]
fn api_003_release_buf_breaking_previous_tag() {
    // contract: API-003
    let all = [
        "v0.1.0",
        "v0.2.0-rc",
        "v0.1.1",
        "v0.3.0",
        "probe-0.1.0",
        "junk",
    ]
    .map(str::to_owned);
    assert_eq!(tags::previous(&all, "v0.2.0").as_deref(), Some("v0.1.1"));
    assert_eq!(
        tags::previous(&all, "v0.2.0-rc.2").as_deref(),
        Some("v0.1.1")
    );
    assert_eq!(tags::previous(&all, "v0.1.0"), None);
    assert_eq!(tags::previous(&[], "v0.0.0-rc"), None);
    let against = " --against \".git#tag=${PREVIOUS}\"";
    refuses(&[
        (against, "", "buf"),
        // An expression interpolated into `run:` is refused: the tag goes through the environment.
        (
            against,
            " --against \".git#tag=${{ needs.preflight.outputs.previous }}\"",
            "buf",
        ),
        ("contracts, buf, bench", "contracts, bench", "buf"),
    ]);
}

/// Serves `body` for every URL it is asked for, recording the URLs; `None` fails the download.
struct FakeFetch {
    body: Option<Vec<u8>>,
    asked: RefCell<Vec<String>>,
}

impl FakeFetch {
    fn serving(body: Option<&[u8]>) -> Self {
        Self {
            body: body.map(<[u8]>::to_vec),
            asked: RefCell::default(),
        }
    }
}

impl Fetch for FakeFetch {
    fn fetch(&self, url: &str, dest: &Path) -> Result<()> {
        self.asked.borrow_mut().push(url.to_owned());
        match &self.body {
            Some(body) => fs::write(dest, body).map_err(xtask::report::XtaskError::io(dest)),
            None => Err(xtask::release::exec::refuse("fetch", "curl: (22) 404")),
        }
    }
}

/// A manifest whose two gateway hashes are the SHA-256 of `body`.
fn manifest_for(body: &[u8]) -> String {
    let hex = Sha256::digest(body).iter().fold(String::new(), |mut h, b| {
        write!(h, "{b:02x}").unwrap();
        h
    });
    let text = manifest(&key(1));
    let mut out = String::new();
    for line in text.lines() {
        if line.starts_with("sha256 = ") {
            writeln!(out, "sha256 = \"{hex}\"").unwrap();
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Docker that knows every image; `spoil` changes one answer.
fn docker(spoil: &'static str) -> impl Fn(&Call) -> Result<Ran> {
    move |c: &Call| {
        let line = c.line();
        let reference = c.args.last().cloned().unwrap_or_default();
        Ok(if line.contains("imagetools inspect") {
            let platforms = if spoil == "arm64" {
                "[{\"platform\":{\"os\":\"linux\",\"architecture\":\"amd64\"}}]"
            } else {
                "[{\"platform\":{\"os\":\"linux\",\"architecture\":\"amd64\"}},{\"platform\":{\"os\":\"linux\",\"architecture\":\"arm64\"}},{\"platform\":{\"os\":\"unknown\",\"architecture\":\"unknown\"}}]"
            };
            Ran::ok(format!(
                "{{\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\"manifests\":{platforms}}}"
            ))
        } else if line.contains(" pull ") && spoil == "pull" {
            Ran::failed("manifest unknown")
        } else if line.contains("image inspect") {
            let digest = if spoil == "repodigests" {
                "other@sha256:00".to_owned()
            } else {
                reference.clone()
            };
            Ran::ok(format!("[\"{digest}\"]\n"))
        } else {
            Ran::ok("")
        })
    }
}

#[test]
fn release_live_check_refuses_mismatch() {
    // contract: OPS-006
    let body = b"gateway tarball".to_vec();
    let text = manifest_for(&body);
    let tmp = scratch("live");
    let good = FakeFetch::serving(Some(&body));
    let docker_ok = docker("");
    assert_eq!(
        messages(&live::check(&text, &good, &docker_ok, &tmp).unwrap()),
        ""
    );
    assert_eq!(good.asked.borrow().len(), 2, "both architectures' tarballs");
    let mut changed = body.clone();
    changed[0] ^= 1;
    let bad = FakeFetch::serving(Some(&changed));
    let found = messages(&live::check(&text, &bad, &docker_ok, &tmp).unwrap());
    assert!(
        found.contains("openshell.gateway.x86_64") && found.contains("openshell.gateway.aarch64"),
        "{found}"
    );
    let failed = FakeFetch::serving(None);
    assert!(
        messages(&live::check(&text, &failed, &docker_ok, &tmp).unwrap())
            .contains("openshell.gateway")
    );
    let http = text.replace("url    = \"https://", "url    = \"http://");
    let none = FakeFetch::serving(Some(&body));
    assert!(messages(&live::check(&http, &none, &docker_ok, &tmp).unwrap()).contains("https"));
    assert!(
        none.asked.borrow().is_empty(),
        "an http URL is refused before any fetch"
    );
    for (spoil, expect) in [
        ("arm64", "linux/arm64"),
        ("pull", "pull"),
        ("repodigests", "RepoDigests"),
    ] {
        let found = messages(&live::check(&text, &good, &docker(spoil), &tmp).unwrap());
        assert!(found.contains(expect), "{spoil}: {found}");
        assert!(
            found.contains("fort.images.probe"),
            "the probe is checked too: {found}"
        );
    }
    let pulled = RefCell::new(Vec::new());
    let record = |c: &Call| {
        if c.args.iter().any(|a| a == "pull") {
            pulled.borrow_mut().push(c.args.last().cloned().unwrap());
        }
        docker_ok(c)
    };
    live::check(&text, &good, &record, &tmp).unwrap();
    assert_eq!(pulled.borrow().len(), 4);
    assert!(pulled.borrow().contains(&PROBE.to_owned()));
}

#[test]
fn release_dry_run_resolves_every_entry() {
    let text = manifest(&key(1));
    let out = "S05 install /opt/fort/releases/0.0.0/bin\nS06 install /opt/openshell/releases/0.1.9/bin/openshell-gateway\n\
S07 image ghcr.io/nvidia/openshell/supervisor@sha256:f1ec231b5dbe5b6a40c33acb2ac847995aabb959a56134ef6d7d7aa4f43199d3\n\
S07 image ghcr.io/nvidia/openshell/sandbox@sha256:e57d07cd6cc1fc314b80368d6b51ec6fbf825fb62cd8f081312941180846866f\n\
S07 image nvcr.io/nvidia/base/ubuntu@sha256:7e0f726d635d440d28a7f18e6498d3bdb76c7038bd4c90a090c21eb7c9f40686\n";
    assert_eq!(messages(&live::dry_run_check(&text, out)), "");
    let missing = out.replace("S06", "S08");
    assert!(messages(&live::dry_run_check(&text, &missing)).contains("S06"));
    let no_image = out.replace("nvcr.io", "docker.io");
    assert!(messages(&live::dry_run_check(&text, &no_image)).contains("default_image"));
}

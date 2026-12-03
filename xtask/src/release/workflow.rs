//! The release gates `release.yml` must keep: a line-based check of the fixed style its header
//! comment documents (jobs at two spaces, their keys at four, inline lists). It checks that
//! `assemble` waits on every gate (ENF-009's blocking benchmark, API-003's `buf breaking` against
//! the previous release, the e2e suites on both architectures, the live check) and that `publish`
//! verifies before it publishes and refuses rc tags; and that `dry-run-install` installs this
//! run's assembled release, read-only, checks the private probe's pre-pull, and fails when
//! `fort up --dry-run` does; that the probe jobs run only on a pushed `probe-*` tag; and that
//! the jobs use the hosted runner as `e2e.yml` and `buf.yml` do (`host_rules`).

/// Every job `assemble` must wait on.
pub const GATES: [&str; 8] = [
    "preflight",
    "contracts",
    "buf",
    "bench",
    "bench-musl",
    "build",
    "e2e",
    "live",
];

/// The e2e suites the release runs, on both architectures.
pub const SUITES: [&str; 4] = ["enforcement", "control", "ops", "security"];

/// The artifact `assemble` uploads with every file of the draft, which `dry-run-install` installs.
pub const RELEASE_ARTIFACT: &str = "assembled-release";

/// Each job's lines (comments dropped), in file order.
fn jobs(text: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut in_jobs = false;
    for line in text.lines() {
        if line.trim_start().starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            in_jobs = line.trim_end() == "jobs:";
            continue;
        }
        if !in_jobs {
            continue;
        }
        let job = line
            .strip_prefix("  ")
            .filter(|r| !r.starts_with(' '))
            .and_then(|r| r.trim_end().strip_suffix(':'));
        match (job, out.last_mut()) {
            (Some(name), _) => out.push((name.to_owned(), Vec::new())),
            (None, Some((_, body))) => body.push(line.trim().to_owned()),
            (None, None) => {}
        }
    }
    out
}

fn list(line: &str, key: &str) -> Option<Vec<String>> {
    let rest = line.strip_prefix(key)?.trim();
    let inner = rest.strip_prefix('[')?.strip_suffix(']')?;
    Some(inner.split(',').map(|s| s.trim().to_owned()).collect())
}

/// Every gate `text` is missing; empty when the release waits on all of them.
pub fn check_gates(text: &str) -> Vec<String> {
    let jobs = jobs(text);
    let body = |name: &str| {
        jobs.iter()
            .find(|(n, _)| n == name)
            .map(|(_, b)| b.as_slice())
    };
    let has = |name: &str, pred: &dyn Fn(&str) -> bool| {
        body(name).is_some_and(|b| b.iter().any(|l| pred(l)))
    };
    let mut out = Vec::new();
    let needs = body("assemble")
        .and_then(|b| b.iter().find_map(|l| list(l, "needs:")))
        .unwrap_or_default();
    for gate in GATES {
        if !needs.iter().any(|n| n == gate) {
            out.push(format!("assemble.needs lacks `{gate}`"));
        }
    }
    if !has("bench", &|l| l == "uses: ./.github/workflows/bench.yml")
        || !has("bench", &|l| l == "enforce: true")
    {
        out.push(
            "bench must be `uses: ./.github/workflows/bench.yml` with `enforce: true` (ENF-009)"
                .to_owned(),
        );
    }
    if !has("bench-musl", &|l| l == "FORT_BENCH_ENFORCE: \"1\"") {
        out.push("bench-musl must set FORT_BENCH_ENFORCE: \"1\" (ENF-009)".to_owned());
    }
    if !has("buf", &|l| {
        l.contains("buf breaking --against \".git#tag=${PREVIOUS}\"")
    }) {
        out.push("buf must run `buf breaking --against \".git#tag=${PREVIOUS}\"`, the previous release passed through the environment (API-003)".to_owned());
    }
    let matrix = |key: &str| {
        body("e2e")
            .and_then(|b| b.iter().find_map(|l| list(l, key)))
            .unwrap_or_default()
    };
    let suites = matrix("suite:");
    let arches = matrix("arch:");
    let all_suites = SUITES.iter().all(|s| suites.iter().any(|x| x == s));
    let both = ["x86_64", "aarch64"]
        .iter()
        .all(|a| arches.iter().any(|x| x == a));
    if !all_suites || !both {
        out.push("e2e's matrix must list suite: [enforcement, control, ops, security] and arch: [x86_64, aarch64]".to_owned());
    }
    job_rules(&jobs, &mut out);
    out
}

/// The rules on single jobs' steps, after the gates.
fn job_rules(jobs: &[(String, Vec<String>)], out: &mut Vec<String>) {
    let body = |name: &str| {
        jobs.iter()
            .find(|(n, _)| n == name)
            .map_or(&[][..], |(_, b)| b.as_slice())
    };
    publish_rules(body("publish"), body("assemble"), out);
    dry_run_rules(body("dry-run-install"), body("assemble"), out);
    probe_rules(body("probe-build"), out);
    host_rules(jobs, body("e2e"), out);
}

/// `dry-run-install` reads the release from this run's `assembled-release` artifact, never the
/// draft (hidden from a read-only token), keeps `contents: read`, and pipes `fort up --dry-run`
/// through `tee` only under `set -o pipefail`, so the dry run's own exit status decides.
fn dry_run_rules(dry: &[String], assemble: &[String], out: &mut Vec<String>) {
    let name = format!("name: {RELEASE_ARTIFACT}");
    if !assemble.contains(&name) {
        out.push(format!(
            "assemble must upload `out/` as the `{RELEASE_ARTIFACT}` artifact"
        ));
    }
    let downloads = dry.iter().any(|l| {
        l.contains("gh run download \"${GITHUB_RUN_ID}\"")
            && l.contains(&format!("-n {RELEASE_ARTIFACT}"))
    });
    let draft = dry.iter().any(|l| l.contains("gh release download"));
    let write = dry
        .iter()
        .any(|l| l.starts_with("contents:") && l != "contents: read");
    if !downloads || draft || write {
        out.push(format!("dry-run-install must install from this run's `{RELEASE_ARTIFACT}` artifact (`gh run download`), never the draft, with `contents: read`"));
    }
    // Every `fort up --dry-run` line, and at least one: a piped one needs `set -o pipefail`
    // earlier on its own line or in its own multi-line step (the lines back to the step's `- `);
    // a one-line `- run:` is a step of its own.
    let runs: Vec<(usize, &String)> = dry
        .iter()
        .enumerate()
        .filter(|(_, l)| l.contains("fort up --dry-run"))
        .collect();
    let guarded = !runs.is_empty()
        && runs.iter().all(|&(at, line)| {
            let inline = line
                .split_once('|')
                .is_some_and(|(before, _)| before.contains("set -o pipefail"));
            let mut step = dry
                .iter()
                .take(at)
                .rev()
                .take_while(|l| !l.starts_with("- "));
            let earlier = !line.starts_with("- ") && step.any(|l| l == "set -o pipefail");
            !line.contains('|') || inline || earlier
        });
    if !guarded {
        out.push("dry-run-install must run `fort up --dry-run` (piped to `tee`) under `set -o pipefail`, so its own exit status decides".to_owned());
    }
    // The private probe's path (plan decision 2a), on an empty image cache.
    let has = |all: &[&str]| dry.iter().any(|l| all.iter().all(|p| l.contains(p)));
    let probe = dry.iter().any(|l| l == "packages: read")
        && has(&["docker login ghcr.io", "--password-stdin"])
        && has(&["docker image rm"])
        && has(&["install.sh", "--probe-login"])
        && has(&["docker image inspect \"$pin\""]);
    // The tamper check flips a byte and confirms the copy differs, so it is never a no-op.
    if !has(&["d[100] ^= 0xFF"]) || !has(&["if cmp -s", "exit 1"]) {
        out.push("dry-run-install's tamper check must flip a byte (`^= 0xFF`) and refuse a copy `cmp` finds unchanged".to_owned());
    }
    if !probe {
        out.push("dry-run-install must check the private probe's path: `packages: read`, `docker login ghcr.io --password-stdin`, `docker image rm`, `install.sh --probe-login`, then `docker image inspect` of the pinned digest".to_owned());
    }
}

/// How the jobs use the hosted runner (#212 Fable final at 3651b48e0):
/// - `e2e` installs the pinned toolchain and makes the runner a stock Ubuntu host, as `e2e.yml`
///   does (SPA-642);
/// - no job runs cargo as the runner user after a root cargo run, which owns `target/`;
/// - a write into root's `/usr/local/bin` goes through `sudo`.
fn host_rules(jobs: &[(String, Vec<String>)], e2e: &[String], out: &mut Vec<String>) {
    let stock = [
        "rustup toolchain install",
        "- name: Make the runner a stock Ubuntu host",
        "sudo sed -i '/^XDG_CONFIG_HOME=/d' /etc/environment",
        "echo \"127.0.1.1 $h\" | sudo tee -a /etc/hosts",
    ];
    for line in stock {
        if !e2e.iter().any(|l| l == line) {
            out.push(format!("e2e must install the pinned toolchain and make the runner a stock Ubuntu host as e2e.yml does (SPA-642): no `{line}`"));
        }
    }
    for (name, body) in jobs {
        let root_cargo = body
            .iter()
            .position(|l| l.contains("sudo") && l.contains("cargo "));
        let user_cargo = root_cargo.and_then(|at| {
            body.iter()
                .skip(at + 1)
                .find(|l| l.contains("cargo ") && !l.contains("sudo"))
        });
        if let Some(line) = user_cargo {
            out.push(format!("{name}: `{line}` runs cargo as the runner user after a root cargo run, which owns target/"));
        }
        let unprivileged = body.iter().find(|l| {
            l.contains("/usr/local/bin/")
                && ((l.contains("curl ") && !l.contains("sudo curl "))
                    || (l.contains("chmod ") && !l.contains("sudo chmod ")))
        });
        if let Some(line) = unprivileged {
            out.push(format!(
                "{name}: `{line}` writes into /usr/local/bin without sudo"
            ));
        }
    }
}

/// The probe jobs push an image: only on a pushed `probe-*` tag, never a dispatch.
fn probe_rules(probe_build: &[String], out: &mut Vec<String>) {
    let guard = "if: github.event_name == 'push' && github.ref_type == 'tag' && startsWith(github.ref_name, 'probe-')";
    if !probe_build.iter().any(|l| l == guard) {
        out.push(format!(
            "probe-build must run only on a pushed probe tag: `{guard}`"
        ));
    }
}

/// `publish` publishes only through `cargo xtask release publish --tag` (main, the tested run,
/// verify, then edit) and refuses rc tags; `assemble` uploads the `SHA256SUMS` that `sign` and
/// `publish` hold the draft to.
fn publish_rules(publish: &[String], assemble: &[String], out: &mut Vec<String>) {
    let xtask = publish
        .iter()
        .any(|l| l.contains("cargo xtask release publish --tag"));
    let bare_edit = publish.iter().any(|l| l.contains("gh release edit"));
    let rc = publish.iter().any(|l| l.contains("-rc"));
    if !xtask || bare_edit || !rc {
        out.push("publish must refuse rc tags and publish only through `cargo xtask release publish --tag`, never a bare `gh release edit`".to_owned());
    }
    if !assemble.iter().any(|l| l == "name: assembled-sums") {
        out.push("assemble must upload its SHA256SUMS as the `assembled-sums` artifact, which sign and publish hold the draft to".to_owned());
    }
}

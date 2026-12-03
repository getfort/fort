//! The install: a tampered tarball refused (OPS-006), a failed prerequisite and its override
//! (OPS-005, which is the suite's install), readiness order (OPS-003), `fort up` twice
//! (OPS-001) and the bootstrap token issued once (OPS-013, AUTH-009).

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;

use crate::ctx::Ctx;
use crate::ledger::{self, of_kind};
use crate::setup::{diff, sha256_nonempty, snapshot, up};
use crate::support::{self, show, show_u64, switch};
use crate::util::{Context as _, Res, contains, ensure, find_str, stdout};

/// What OPS-005's snapshot covers.
const PREREQ_PATHS: [&str; 5] = [
    "/etc/fort",
    "/etc/openshell",
    "/opt",
    "/var/lib/fort",
    "/etc/systemd/system",
];
/// What OPS-001's covers: the rendered files and binaries (`/var/lib/fort` holds the live
/// databases, which fortd writes all the time).
const UP_PATHS: [&str; 5] = [
    "/etc/fort",
    "/etc/openshell",
    "/opt/fort",
    "/opt/openshell",
    "/etc/systemd/system",
];
const UNITS: [&str; 3] = ["fortd", "openshell-gateway", "fort-firewall"];

/// The words of `fort up`'s step lines (`S07 skip /etc/fort/fortd.toml`), the check (`S01`) and
/// parameter (`S02`) lines left out.
pub fn step_words(output: &str) -> Vec<(String, String)> {
    output
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let (s, word) = (w.next()?, w.next()?);
            let n: u32 = s.strip_prefix('S')?.parse().ok()?;
            (n > 2).then(|| (s.to_owned(), word.to_owned()))
        })
        .collect()
}

/// `fort up`'s refusal of a tarball whose sha256 differs from the release manifest's
/// (`the OpenShell gateway tarball does not match the release manifest (sha256 <hex>)`).
pub fn names_hash_mismatch(output: &str) -> bool {
    output.lines().any(|l| {
        l.contains("tarball does not match the release manifest") && l.contains("(sha256 ")
    })
}

/// `ops_006_hash_mismatch`.
pub fn ops_006_hash_mismatch(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-006
    let bad = ctx.artefact("tampered-openshell.tar.gz")?;
    let mut bytes = std::fs::read(&ctx.env.tarball).ctx("tarball")?;
    let mid = bytes.len() / 2;
    let b = bytes.get_mut(mid).ctx("an empty tarball")?;
    *b ^= 0xff;
    std::fs::write(&bad, bytes).ctx("tampered tarball")?;
    let mut tampered = std::mem::replace(&mut ctx.env.tarball, bad);
    let result = up(ctx, &[]);
    std::mem::swap(&mut ctx.env.tarball, &mut tampered);
    let (code, text) = result?;
    ensure(
        code == 1,
        format!("fort up with a tampered tarball exited {code}"),
    )?;
    // Positive: the refusal is the hash check's own (`up/bins.rs`), not another failure.
    ensure(
        names_hash_mismatch(&text),
        format!("the refusal does not name the sha256 mismatch: {text}"),
    )?;
    let releases = std::fs::read_dir("/opt/openshell/releases").map_or(0, Iterator::count);
    ensure(
        releases == 0,
        "a release was unpacked under /opt/openshell/releases",
    )?;
    ensure(
        !Path::new("/opt/openshell/current").exists(),
        "/opt/openshell/current exists",
    )
}

/// `/sys/kernel/security/lsm` without landlock.
fn fake_lsm() -> Res<String> {
    let real = std::fs::read_to_string("/sys/kernel/security/lsm").ctx("lsm")?;
    let kept: Vec<&str> = real
        .trim()
        .split(',')
        .filter(|m| *m != "landlock")
        .collect();
    // Outside every compared tree: the run folder lives under the checkout, inside `/opt` on the
    // runner VM, so an artefact there would show up as a change in OPS-005's snapshot.
    let dir = std::path::Path::new("/run/fort-e2e");
    std::fs::create_dir_all(dir).ctx("/run/fort-e2e")?;
    let path = dir.join("lsm-without-landlock");
    std::fs::write(&path, kept.join(",")).ctx("fake lsm")?;
    Ok(path.to_string_lossy().into_owned())
}

/// The changed paths that aren't the harness's own checkout (with its run folder): on the runner
/// VM that is under `/opt`, which OPS-005 compares whole.
pub fn outside(changed: &[String], checkout: &std::path::Path) -> Vec<String> {
    changed
        .iter()
        .filter(|p| !std::path::Path::new(p).starts_with(checkout))
        .cloned()
        .collect()
}

/// `fort up` in a private mount namespace where the LSM list lacks landlock.
fn up_without_landlock(ctx: &Ctx, extra: &[&str]) -> Res<(i32, String)> {
    let lsm = fake_lsm()?;
    let script = format!("mount --bind {lsm} /sys/kernel/security/lsm && exec \"$@\"");
    let mut line: Vec<String> = [
        "unshare",
        "-m",
        "--propagation",
        "private",
        "sh",
        "-c",
        &script,
        "sh",
    ]
    .map(str::to_owned)
    .to_vec();
    line.push(ctx.env.fort.clone());
    line.extend(crate::setup::up_args(ctx, extra));
    let out = crate::util::with_stdin(&ctx.guarded(&line), b"")?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((out.status.code().unwrap_or(-1), text))
}

/// `ops_005_prereq_block`: refused with nothing changed; then the override run installs.
pub fn ops_005_prereq_block(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-005
    let before = snapshot(&PREREQ_PATHS)?;
    let (code, text) = up_without_landlock(ctx, &[])?;
    ensure(
        code == 3 && text.contains("landlock"),
        format!("a failed prerequisite exited {code}"),
    )?;
    let changed = outside(&diff(&before, &snapshot(&PREREQ_PATHS)?), &ctx.env.root);
    ensure(
        changed.is_empty(),
        format!("the refused install changed {changed:?}"),
    )?;
    let (code, text) = up_without_landlock(ctx, &["--override-check", "landlock"])?;
    // This run issues the bootstrap token (S21): OPS-013 scans its whole output for it.
    ctx.captured.push(text.clone());
    ensure(
        code == 0,
        format!(
            "the override run exited {code}: {}",
            text.lines().last().unwrap_or_default()
        ),
    )?;
    let rec: Value = serde_json::from_str(
        &std::fs::read_to_string("/var/lib/fort/install.json").ctx("install.json")?,
    )
    .ctx("install.json")?;
    ensure(
        rec["overrides"] == serde_json::json!(["landlock"]),
        format!("install.json overrides {}", rec["overrides"]),
    )?;
    support::fortd_ready()?;
    support::guard_accounts(&ctx.env)?;
    // The first install is the suite's: switch to the derived supervisor before any sandbox
    // exists, so every sandbox's proxy trusts the fake model server (the earlier refused runs
    // stay with the switch off).
    switch::on(ctx)?;
    // The first apply widens what agents may do: a person must pre-approve it (O1, API-013).
    ctx.sign_in_applier()?;
    let all = ledger::export(ctx)?;
    ensure(
        of_kind(&all, "install_override")
            .iter()
            .any(|e| e.stream == "system" && e.payload["check"] == "landlock"),
        "no install_override for landlock in the system stream",
    )
}

/// `ops_003_ready_order`.
pub fn ops_003_ready_order(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-003
    let invocation = |unit: &str| -> Res<String> {
        Ok(show(unit, &["InvocationID"])?
            .get("InvocationID")
            .cloned()
            .unwrap_or_default())
    };
    let before = invocation("fortd")?;
    stdout("systemctl", &["stop", "openshell-gateway", "fortd"])?;
    stdout("systemctl", &["start", "openshell-gateway"])?;
    support::wait_active("openshell-gateway", Duration::from_mins(1))?;
    // `ActiveEnterTimestampMonotonic` keeps the previous activation's value while a unit is
    // inactive, so the comparison counts only for a fortd that really ran again.
    let after = invocation("fortd")?;
    ensure(
        !after.is_empty() && after != before,
        format!("fortd was not started again (InvocationID {before:?} -> {after:?})"),
    )?;
    let gateway = show_u64("openshell-gateway", "ExecMainStartTimestampMonotonic")?;
    let fortd = show_u64("fortd", "ActiveEnterTimestampMonotonic")?;
    ensure(
        fortd > 0 && gateway > fortd,
        format!("the gateway started at {gateway}, fortd was ready at {fortd}"),
    )?;
    // `Type=notify`: the restart returns only after READY, so everything answers at once.
    stdout("systemctl", &["restart", "fortd"])?;
    for port in [7444, 7417] {
        std::net::TcpStream::connect(("127.0.0.1", port))
            .ctx(&format!("connect 127.0.0.1:{port}"))?;
    }
    for sock in ["/run/fort/icp/validate.sock", "/run/fort/icp/audit.sock"] {
        std::os::unix::net::UnixStream::connect(sock).ctx(&format!("connect {sock}"))?;
    }
    ctx.wait_all_ready()
}

/// `ops_001_up_twice`: on a deployed install every step skips and nothing changes; a hand edit
/// is put back, the edited bytes kept under `/var/backups/fort/`. The derived-supervisor switch
/// is itself an edit of `gateway.toml`, so it is off for the step and on again after it.
pub fn ops_001_up_twice(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-001
    if ctx.deployed.is_empty() {
        support::deploy_sre(ctx, "ops", &[])?;
        switch::assert_supervisor_image(ctx, "drv")?;
    }
    switch::off(ctx)?;
    ctx.wait_all_ready()?;
    let before = snapshot(&UP_PATHS)?;
    let ids: Vec<String> = UNITS
        .iter()
        .map(|u| {
            show(u, &["InvocationID"]).map(|m| m.get("InvocationID").cloned().unwrap_or_default())
        })
        .collect::<Res<_>>()?;
    let (code, text) = up(ctx, &[])?;
    ensure(code == 0, format!("the second fort up exited {code}"))?;
    let words = step_words(&text);
    ensure(
        !words.is_empty() && words.iter().all(|(_, w)| w == "skip"),
        format!("not every step skipped: {words:?}"),
    )?;
    let changed = diff(&before, &snapshot(&UP_PATHS)?);
    ensure(
        changed.is_empty(),
        format!("the second fort up changed {changed:?}"),
    )?;
    let after: Vec<String> = UNITS
        .iter()
        .map(|u| {
            show(u, &["InvocationID"]).map(|m| m.get("InvocationID").cloned().unwrap_or_default())
        })
        .collect::<Res<_>>()?;
    ensure(after == ids, "a unit was restarted")?;
    let path = switch::GATEWAY_TOML;
    let mut edited = std::fs::read(path).ctx("gateway.toml")?;
    edited.extend_from_slice(b"# e2e OPS-001 hand edit\n");
    std::fs::write(path, &edited).ctx("edit gateway.toml")?;
    let (code, _) = up(ctx, &[])?;
    ensure(code == 0, format!("fort up over a hand edit exited {code}"))?;
    ensure(
        sha256_nonempty(Path::new(path))? == switch::expected_gateway_sha(ctx)?,
        "gateway.toml was not restored",
    )?;
    let kept = stdout(
        "bash",
        &[
            "-c",
            "ls -1d /var/backups/fort/*/etc/openshell/gateway.toml",
        ],
    )?;
    let found = kept
        .lines()
        .any(|f| std::fs::read(f).is_ok_and(|b| b == edited));
    ensure(
        found,
        "the edited bytes are not kept under /var/backups/fort",
    )?;
    // The switch back on restarts the gateway, which stops and starts every sandbox.
    switch::on(ctx)?;
    ctx.wait_all_ready()?;
    switch::assert_supervisor_image(ctx, "drv")
}

/// `ops_013_bootstrap_once`.
pub fn ops_013_bootstrap_once(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-013
    // contract: AUTH-009
    // The issuing run (OPS-005's install) first, then the two reruns, which issue nothing.
    let mut captured = ctx.captured.concat();
    // Positive: this is the issuing run's output (S21 reports the token it wrote, never its value).
    ensure(
        captured.contains("bootstrap token written to"),
        "the captured output is not the run that issued the bootstrap token",
    )?;
    for _ in 0..2 {
        let out = ctx.fort(&["admin", "bootstrap"])?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        ensure(
            text.to_ascii_lowercase().contains("exist"),
            format!("bootstrap did not say the admin exists: {text}"),
        )?;
        captured.push_str(&text);
    }
    let tokens = ctx.fort_json(&["identity", "token", "list"])?;
    let list = tokens["tokens"].as_array().cloned().unwrap_or_default();
    ensure(
        list.len() == 1,
        format!("{} tokens, want the one fort up issued", list.len()),
    )?;
    let expires = find_str(&list[0], &["expires_time", "expiresTime"])
        .ctx("the token's expiry")?
        .to_owned();
    let at: u64 = stdout("date", &["-u", "-d", &expires, "+%s"])?
        .trim()
        .parse()
        .ctx("expiry")?;
    ensure(
        at <= crate::util::now_ms() / 1000 + 24 * 3600,
        "the bootstrap token outlives 24 h",
    )?;
    token_nowhere(ctx, &captured)
}

/// The bootstrap token's file is private, and its value is nowhere it must not be.
fn token_nowhere(ctx: &Ctx, captured: &str) -> Res<()> {
    let file = "/root/.config/fort/credentials/local.json";
    let meta = std::fs::metadata(file).ctx("credential file")?;
    ensure(
        meta.mode() & 0o777 == 0o600 && meta.uid() == 0,
        format!("{file} is {:o} uid {}", meta.mode() & 0o777, meta.uid()),
    )?;
    let cred: Value = serde_json::from_str(&std::fs::read_to_string(file).ctx("credential")?)
        .ctx("credential")?;
    let token = cred["token"]
        .as_str()
        .filter(|t| t.len() >= 16)
        .ctx("the bootstrap token")?
        .to_owned();
    ensure(
        !captured.contains(&token),
        "the token is in bootstrap's output",
    )?;
    let since = format!("@{}", ctx.since_s);
    let journal = stdout(
        "journalctl",
        &["--since", &since, "-o", "cat", "--no-pager"],
    )?;
    ensure(!journal.contains(&token), "the token is in the journal")?;
    let mut db = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        db.extend(std::fs::read(format!("/var/lib/fort/state.db{suffix}")).unwrap_or_default());
    }
    ensure(!contains(&db, token.as_bytes()), "the token is in state.db")?;
    ensure(
        contains(&db, b"$argon2id$"),
        "state.db holds no argon2id hash",
    )
}

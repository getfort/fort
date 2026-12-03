//! Backup and restore (OPS-015) with the shipped binaries: an archive verifies, a corrupt copy
//! fails naming its file, and the restore verifies before it replaces anything.

use std::path::Path;
use std::time::Duration;

use crate::ctx::Ctx;
use serde_json::Value;

use crate::ledger::{self, of_kind};
use crate::setup::sha256_nonempty;
use crate::support::{self, script};
use crate::util::{Context as _, Res, ensure, stdout};

/// The restore's journal once it finished (`backup/journal.rs`'s `DONE`), in its pre-restore
/// directory.
const JOURNAL_DONE: &str = "MOVED.done.json";

/// Fort's own archive layout (`backup/create.rs`): `tar --zstd -cf <archive> -C <files> .`.
/// Repacking the extracted tree once, the same way, keeps every member exactly once (passing
/// the member list back would archive each directory's contents twice).
pub fn repack_args<'a>(copy: &'a str, dir: &'a str) -> [&'a str; 6] {
    ["--zstd", "-cf", copy, "-C", dir, "."]
}

/// Flips one byte inside the largest member other than `MANIFEST.json`, and repacks; the
/// member's path.
fn corrupt_copy(archive: &Path, copy: &Path) -> Res<String> {
    let dir = copy.with_extension("unpacked");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).ctx("unpack dir")?;
    let (a, d, c) = (
        archive.to_string_lossy().into_owned(),
        dir.to_string_lossy().into_owned(),
        copy.to_string_lossy().into_owned(),
    );
    stdout("tar", &["--zstd", "-xpf", &a, "-C", &d])?;
    let list = stdout(
        "bash",
        &[
            "-c",
            &format!(
                "cd '{d}' && find . -type f ! -name MANIFEST.json -printf '%s %P\\n' | sort -n | tail -1"
            ),
        ],
    )?;
    let member = list
        .trim()
        .split_once(' ')
        .map(|(_, p)| p.to_owned())
        .ctx("a member to corrupt")?;
    let path = dir.join(&member);
    let mut bytes = std::fs::read(&path).ctx("member")?;
    let mid = bytes.len() / 2;
    *bytes.get_mut(mid).ctx("an empty member")? ^= 0x01;
    std::fs::write(&path, bytes).ctx("corrupt member")?;
    stdout("tar", &repack_args(&c, &d))?;
    Ok(member)
}

/// Every file a restore replaces that a step can hash while fortd runs (the databases change
/// on their own), and whether the units were left running.
fn untouched_state() -> Res<Vec<String>> {
    let mut facts: Vec<String> = [
        "/var/lib/fort/install.json",
        "/etc/fort/fortd.toml",
        "/etc/openshell/gateway.toml",
    ]
    .iter()
    .map(|f| sha256_nonempty(Path::new(f)))
    .collect::<Res<_>>()?;
    for unit in ["fortd", "openshell-gateway"] {
        facts.push(
            support::show(unit, &["InvocationID"])?
                .get("InvocationID")
                .cloned()
                .unwrap_or_default(),
        );
    }
    facts.push(stdout(
        "bash",
        &[
            "-c",
            "ls -1d /var/backups/fort/pre-restore-* 2>/dev/null || true",
        ],
    )?);
    Ok(facts)
}

/// A copy with one byte flipped fails verify naming that file, and a restore of it is refused
/// before anything stops or is replaced (OPS-015's "verifies before it replaces"): the files,
/// the units' invocations and the pre-restore directories are all as they were.
fn corrupt_refused(ctx: &Ctx, archive: &Path) -> Res<()> {
    let copy = ctx.artefact("backup-a0-corrupt.tar.zst")?;
    let member = corrupt_copy(archive, &copy)?;
    let c = copy.to_string_lossy().into_owned();
    let before = untouched_state()?;
    let bad = ctx.fort(&["backup", "verify", &c])?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&bad.stdout),
        String::from_utf8_lossy(&bad.stderr)
    );
    let named = member.rsplit('/').next().unwrap_or(&member);
    ensure(
        !bad.status.success()
            && text.contains(named)
            && text.contains("does not match its SHA-256"),
        format!("verify of the corrupt copy: {text}"),
    )?;
    let refused = ctx.fort(&["backup", "restore", &c, "--yes"])?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr)
    );
    ensure(
        !refused.status.success() && text.contains(named),
        format!("restore of the corrupt copy: {text}"),
    )?;
    ensure(
        before == untouched_state()?,
        "a refused restore changed files, units or pre-restore copies",
    )
}

/// `ops_015_backup_restore`.
pub fn ops_015_backup_restore(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-015
    ensure(
        !Path::new("/var/lib/fort/up.pending").exists(),
        "up.pending exists before the restore",
    )?;
    let ids: Vec<(String, String)> = ctx
        .deployed
        .iter()
        .map(|a| Ok((a.clone(), ctx.agent_field(a, "sandbox_id")?)))
        .collect::<Res<_>>()?;
    let archive = ctx.artefact("backup-a0.tar.zst")?;
    let a0 = archive.to_string_lossy().into_owned();
    ctx.fort_ok(&["backup", "create", "--out", &a0])?;
    ctx.fort_ok(&["backup", "verify", &a0])?;
    corrupt_refused(ctx, &archive)?;
    support::drive(ctx, "drv", &script(ctx, "one_call")?, &[])?;
    let out = ctx.fort(&["backup", "restore", &a0, "--yes"])?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    ensure(out.status.success(), format!("the restore failed: {text}"))?;
    let sha = sha256_nonempty(&archive)?;
    verified_first(&text, &sha)?;
    restored(ctx, &sha, &ids)
}

/// The pre-restore directory a finished restore names on its last line ("restored; the
/// replaced files are in DIR"), printed after "files placed; starting fortd".
pub fn pre_restore_dir(output: &str) -> Option<&str> {
    let placed = output.find("files placed; starting fortd")?;
    let marker = "restored; the replaced files are in ";
    let done = output.find(marker)?;
    (placed < done)
        .then(|| {
            output[done + marker.len()..]
                .lines()
                .next()
                .unwrap_or("")
                .trim()
        })
        .filter(|d| !d.is_empty())
}

/// The restore's journal order (`backup/restore.rs`): the journal is created only from a
/// verified archive, carrying the hash the verify computed, and before the first file is moved
/// aside; it then lists every move and every placed file in order. So a finished journal with the
/// archive's hash, its moves and its placed files shows the verify came before any replacement.
pub fn journal_verified_first(journal: &Value, archive_sha: &str) -> Res<()> {
    let hash = journal["archive_sha256"].as_str().unwrap_or_default();
    ensure(
        !archive_sha.is_empty() && hash.ends_with(archive_sha),
        format!("the restore journal's archive_sha256 {hash:?} is not the archive's {archive_sha}"),
    )?;
    let count = |k: &str| journal[k].as_array().map_or(0, Vec::len);
    ensure(
        count("moves") > 0 && count("placed") > 0 && journal["entry"].is_string(),
        format!("the restore journal records no moves, placed files or entry: {journal}"),
    )
}

/// The restore printed its two lines in order, and its finished journal shows the verify first.
fn verified_first(output: &str, archive_sha: &str) -> Res<()> {
    let dir = pre_restore_dir(output).ctx("the restore's output names no pre-restore directory")?;
    let path = Path::new(dir).join(JOURNAL_DONE);
    let journal: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).ctx("the restore journal")?)
            .ctx("the restore journal")?;
    journal_verified_first(&journal, archive_sha)
}

/// After the restore: both units back, the agents on their old sandboxes, the restore in the
/// `system` stream, and the ledger verifying offline.
fn restored(ctx: &Ctx, sha: &str, ids: &[(String, String)]) -> Res<()> {
    for unit in ["fortd", "openshell-gateway"] {
        support::wait_active(unit, Duration::from_mins(2))?;
    }
    ctx.wait_all_ready()?;
    for (agent, id) in ids {
        ensure(
            ctx.agent_field(agent, "sandbox_id")? == *id,
            format!("{agent} is on a new sandbox after the restore"),
        )?;
    }
    let all = ledger::wait_for(ctx, "restored_from_backup", Duration::from_mins(1), |all| {
        of_kind(all, "restored_from_backup").iter().any(|e| {
            e.stream == "system"
                && e.payload["archive_sha256"]
                    .as_str()
                    .is_some_and(|h| h.ends_with(sha))
        })
    })?;
    drop(all);
    let export = ctx.artefact(&format!(
        "exports/after-restore-{}",
        crate::util::random_hex(3)?
    ))?;
    std::fs::create_dir_all(export.parent().ctx("exports")?).ctx("exports dir")?;
    let x = export.to_string_lossy().into_owned();
    ctx.fort_ok(&["ledger", "export", "--out", &x])?;
    ctx.fort_ok(&[
        "ledger",
        "verify",
        &x,
        "--key",
        "@/var/lib/fort/keys/ledger.pub",
    ])
    .map(drop)
}

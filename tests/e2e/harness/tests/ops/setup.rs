//! The `ops` suite's setup (M18c): a pristine host, the 6 GiB loop filesystem for
//! `/var/lib/fort` (decision 7), the fakes, and `Tree`, the file snapshot OPS-001 and OPS-005
//! compare. The install itself is OPS-005's override run.

use std::collections::BTreeMap;
use std::path::Path;

use fort_e2e::install;

use crate::common::{self, TrustedCa};
use crate::ctx::{Ctx, Env};
use crate::util::{Context as _, Res, ensure, run, stdout};

const LOOP_SIZE: &str = "6G";
const FORT_STATE: &str = "/var/lib/fort";

/// Refuses a used host: the suite installs Fort itself, several times.
pub fn pristine() -> Res<()> {
    for path in ["/etc/fort", FORT_STATE, "/opt/fort"] {
        ensure(
            !Path::new(path).exists(),
            format!("not a fresh host: {path} exists"),
        )?;
    }
    ensure(
        !run("getent", &["passwd", "fort"])?.status.success(),
        "not a fresh host: user `fort` exists",
    )
}

/// A file's sha256, or an error where the shared `support::sha256_file` gives `""`: an empty
/// hash would make every comparison or suffix match that uses it hold.
pub fn sha256_nonempty(path: &Path) -> Res<String> {
    let sha = crate::support::sha256_file(path);
    ensure(
        !sha.is_empty(),
        format!("{} could not be hashed", path.display()),
    )?;
    Ok(sha)
}

/// Bytes free on the filesystem holding `path`.
pub fn free_bytes(path: &str) -> Res<u64> {
    let out = stdout("df", &["-B1", "--output=avail", path])?;
    out.lines()
        .nth(1)
        .and_then(|l| l.trim().parse().ok())
        .ctx("df avail")
}

/// The loop filesystem: an ext4 image on `/mnt` when present, else `/var/tmp`, mounted at
/// `/var/lib/fort` before any `fort up`, and left mounted (M18a's finish still uses it).
pub fn mount_loop() -> Res<()> {
    let mnt = if Path::new("/mnt").is_dir() {
        Some(free_bytes("/mnt")?)
    } else {
        None
    };
    let dir = if mnt.is_some_and(|f| f > 20 << 30) {
        "/mnt"
    } else {
        "/var/tmp"
    };
    if dir == "/var/tmp" {
        // The numbers it found, so a runner that falls short says by how much (SPA-681).
        let tmp = free_bytes("/var/tmp")?;
        ensure(
            tmp >= 20 << 30,
            format!(
                "less than 20 GiB free and no /mnt with more: /var/tmp has {} MiB, /mnt {}",
                tmp >> 20,
                mnt.map_or_else(
                    || "is absent".to_owned(),
                    |f| format!("has {} MiB", f >> 20)
                )
            ),
        )?;
    }
    let image = format!("{dir}/fort-e2e-var-lib-fort.img");
    stdout("fallocate", &["-l", LOOP_SIZE, &image])?;
    stdout("mkfs.ext4", &["-F", "-q", &image])?;
    std::fs::create_dir_all(FORT_STATE).ctx("mount point")?;
    stdout("mount", &["-o", "loop", &image, FORT_STATE])?;
    // The install creates the tree with its own owners and modes; the mount point starts empty.
    let _ = std::fs::remove_dir_all(format!("{FORT_STATE}/lost+found"));
    Ok(())
}

/// The fakes started and trusted; the host checked and the loop filesystem mounted.
pub async fn begin(plan: &[&str]) -> Res<(Ctx, TrustedCa)> {
    pristine()?;
    let env = Env::read()?;
    mount_loop()?;
    let fakes = common::start_fakes(install::FAKE_MODEL_ADDR).await;
    let ca = TrustedCa::new(&format!("{}{}", fakes.idp_ca_pem, fakes.model.ca_pem()));
    Ok((Ctx::new("ops", env, fakes, plan)?, ca))
}

/// `fort up`'s arguments for this run, with `extra` flags.
pub fn up_args(ctx: &Ctx, extra: &[&str]) -> Vec<String> {
    let mut args = install::up_args(
        &ctx.fakes.idp.issuer(),
        &ctx.env.tarball,
        &ctx.env.images_dir,
    );
    args.extend(extra.iter().map(|a| (*a).to_owned()));
    args
}

/// `fort up` with the staged binary (or `fort`), as a guarded call; exit code and all output.
/// Whatever it exits, the derived-supervisor switch is applied again afterwards when that
/// `fort up` put `gateway.toml` back and fortd serves (`switch::after_up`).
pub fn up_with(ctx: &mut Ctx, fort: &str, extra: &[&str]) -> Res<(i32, String)> {
    let mut line = vec![fort.to_owned()];
    line.extend(up_args(ctx, extra));
    // How long each install takes and how many images it loaded (SPA-681, `timings.jsonl`).
    let (began, images_before) = (std::time::Instant::now(), image_ids());
    let out = crate::util::with_stdin(&ctx.guarded(&line), b"")?;
    let loaded = image_ids().difference(&images_before).count();
    ctx.steps.timing(&serde_json::json!({
        "kind": "fort_up", "step": ctx.steps.current(),
        "ms": u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX),
        "exit": out.status.code(), "images_loaded": loaded,
    }));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    crate::support::switch::after_up(ctx)?;
    Ok((out.status.code().unwrap_or(-1), text))
}

/// The ids of the images Docker holds (empty when it cannot say: timings only).
fn image_ids() -> std::collections::BTreeSet<String> {
    stdout("docker", &["images", "-q", "--no-trunc"])
        .map(|t| t.lines().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// [`up_with`] the staged `fort`.
pub fn up(ctx: &mut Ctx, extra: &[&str]) -> Res<(i32, String)> {
    let fort = ctx.env.fort.clone();
    up_with(ctx, &fort, extra)
}

/// The ids of the doctor checks that fail, other than `except`.
pub fn fails_other_than(report: &serde_json::Value, except: &str) -> Vec<String> {
    report["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["result"] == "fail" && c["id"] != except)
        .filter_map(|c| c["id"].as_str().map(str::to_owned))
        .collect()
}

/// `fort doctor` as a healthy install shows it: exit 0 with the switch off. With the switch on
/// the doctor rightly fails D07 for the switched `gateway.toml`, so then no other check may
/// fail, and D07 must be exactly the switch's (`switch::expect_d07`).
pub fn doctor_healthy(ctx: &Ctx) -> Res<()> {
    let (ok, report) = crate::support::doctor(ctx)?;
    if ctx.switched.is_none() {
        return ensure(ok, "fort doctor fails");
    }
    let others = fails_other_than(&report, "D07");
    ensure(
        others.is_empty(),
        format!("fort doctor fails {others:?} besides the switched D07"),
    )?;
    let (level, detail) = crate::support::check(&report, "D07")?;
    crate::support::switch::expect_d07(ctx, &level, &detail)
}

/// One file's facts in a [`Tree`].
pub type Facts = (String, String, String, String);

/// A snapshot: path → (sha256, mtime, mode, owner), plus pseudo-entries for the nft ruleset
/// and the passwd database.
pub type Tree = BTreeMap<String, Facts>;

/// `find -printf '%p\t%T@\t%m\t%u:%g\n'` and `sha256sum` output joined into a [`Tree`].
pub fn parse_tree(find: &str, sums: &str) -> Tree {
    let hashes: BTreeMap<&str, &str> = sums
        .lines()
        .filter_map(|l| l.split_once("  ").map(|(h, p)| (p, h)))
        .collect();
    find.lines()
        .filter_map(|l| {
            let mut fields = l.split('\t');
            let (path, time, mode, owner) = (
                fields.next()?,
                fields.next()?,
                fields.next()?,
                fields.next()?,
            );
            let hash = hashes.get(path).copied().unwrap_or("-");
            Some((
                path.to_owned(),
                (
                    hash.to_owned(),
                    time.to_owned(),
                    mode.to_owned(),
                    owner.to_owned(),
                ),
            ))
        })
        .collect()
}

/// The paths whose facts differ between two snapshots, or that one of them lacks.
pub fn diff(a: &Tree, b: &Tree) -> Vec<String> {
    let mut out: Vec<String> = a
        .iter()
        .filter(|(p, f)| b.get(*p) != Some(f))
        .map(|(p, _)| p.clone())
        .collect();
    out.extend(b.keys().filter(|p| !a.contains_key(*p)).cloned());
    out
}

/// The harness's own guard table's header, as `nft list ruleset` prints it (the name is the
/// runner's, `util::GUARD_TABLE`): systemd fills its sets as units start and stop.
fn harness_table() -> String {
    format!("table inet {} {{", crate::util::GUARD_TABLE)
}

/// The firewall configuration with transient state left out, so ordinary traffic and unit
/// churn never look like an installer change: the harness's own table, any packet and byte
/// counters and quota usage `-s` may still show, element `expires`/`timeout` countdowns, and
/// the elements of dynamic or timeout sets (filled at run time by design).
pub fn normalise_ruleset(text: &str) -> String {
    let mut out = String::new();
    let (mut skip_depth, mut depth, mut dynamic, mut in_elements) =
        (None::<i32>, 0i32, false, false);
    let harness = harness_table();
    for line in text.lines() {
        let t = line.trim();
        let count = |c: char| i32::try_from(t.matches(c).count()).unwrap_or(0);
        if skip_depth.is_none() && t == harness {
            skip_depth = Some(depth);
        }
        let skipping = skip_depth.is_some();
        depth += count('{') - count('}');
        if skip_depth.is_some_and(|d| depth <= d) {
            skip_depth = None;
            continue;
        }
        if skipping {
            continue;
        }
        if t.starts_with("set ") || t.starts_with("map ") {
            dynamic = false;
        }
        if t.starts_with("flags ") && (t.contains("dynamic") || t.contains("timeout")) {
            dynamic = true;
        }
        let element_line = in_elements || t.starts_with("elements = {");
        if element_line {
            in_elements = !t.ends_with('}');
            if dynamic {
                continue;
            }
        }
        out.push_str(&stateless_words(t, element_line));
        out.push('\n');
    }
    out
}

/// One ruleset line without counter values, quota usage or element countdowns.
fn stateless_words(line: &str, element_line: bool) -> String {
    let mut words: Vec<&str> = Vec::new();
    let mut it = line.split_whitespace();
    while let Some(w) = it.next() {
        let after_counter = words.last() == Some(&"counter");
        match w {
            "packets" | "expires" => {
                it.next();
            }
            "bytes" if after_counter => {
                it.next();
            }
            // `used 2 mbytes`: the value and its unit.
            "used" => {
                it.next();
                it.next();
            }
            "timeout" if element_line => {
                it.next();
            }
            _ => words.push(w),
        }
    }
    words.join(" ")
}

/// A snapshot of `paths` (the ones that exist), the nft ruleset and `getent passwd`.
pub fn snapshot(paths: &[&str]) -> Res<Tree> {
    let present: Vec<&str> = paths
        .iter()
        .copied()
        .filter(|p| Path::new(p).exists())
        .collect();
    let mut tree = if present.is_empty() {
        Tree::new()
    } else {
        let list = present.join(" ");
        let find = stdout(
            "bash",
            &[
                "-c",
                &format!("find {list} -printf '%p\\t%T@\\t%m\\t%u:%g\\n'"),
            ],
        )?;
        let sums = stdout(
            "bash",
            &[
                "-c",
                &format!("find {list} -type f -print0 | xargs -0 -r sha256sum"),
            ],
        )?;
        parse_tree(&find, &sums)
    };
    let digest = |text: String| crate::support::sha256_text(&text);
    tree.insert(
        "<nft ruleset>".to_owned(),
        (
            digest(normalise_ruleset(&stdout(
                "nft",
                &["-s", "list", "ruleset"],
            )?))?,
            String::new(),
            String::new(),
            String::new(),
        ),
    );
    tree.insert(
        "<passwd>".to_owned(),
        (
            digest(stdout("getent", &["passwd"])?)?,
            String::new(),
            String::new(),
            String::new(),
        ),
    );
    Ok(tree)
}

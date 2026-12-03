//! The run record M20a's release gate reads, in the format M18c and the enforcement suite write:
//! `<run>/security/plan.json` (`{"steps": [...]}`: every `#[ignore]` test in run order, before
//! the first runs) and one `steps.jsonl` line per test with `name`, `result` (`passed`, `failed`
//! or `blocked: <reason>` for a test that ends in `pending`), `binary` and the installed fortd's
//! sha256 at the test's start and end. Each machine test takes [`step`] first; the guard's `Drop`
//! writes the line, so a panic still records `failed`.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::sync::{Once, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

/// The installed fortd (M18a's install layout).
pub const LIVE_FORTD: &str = "/opt/fort/current/bin/fortd";
/// The cfg of the escape build (M16b, impl-plan §11).
pub const ESCAPE_CFG: &str = "test_probe_escape";

thread_local! {
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
    static BLOCKED: RefCell<Option<String>> = const { RefCell::new(None) };
    static CLEANUP: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    /// The running test's first panic message, per thread: a panic is recorded by the thread
    /// that panicked, so tests run as threads of one process never see each other's.
    static PANIC: RefCell<Option<String>> = const { RefCell::new(None) };
}
static PLANNED: OnceLock<()> = OnceLock::new();
static HOOK: Once = Once::new();

/// Which fortd a step ran: the shipped one, or the escape build (whose file hash is recorded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Binary {
    Shipped,
    Escape { sha256: String },
}

/// One running test's record; written when dropped. An inner call (`threat_29` runs
/// `sec_007_…`) gets an unarmed guard, so each test has exactly one line.
pub struct Step {
    name: &'static str,
    armed: bool,
    binary: Binary,
    start: Instant,
    sha_start: String,
    /// The fortd whose sha256 is recorded ([`LIVE_FORTD`]), and where the line goes ([`dir`]).
    fortd: PathBuf,
    dir: Option<PathBuf>,
}

/// The record for the test `name` (its function name), on the shipped fortd.
pub fn step(name: &'static str) -> Step {
    begin(name, Binary::Shipped)
}

/// The record for the escape control: `binary: "escape-test"`, the cfg and the escape file's hash.
pub fn escape_step(name: &'static str, escape_sha256: String) -> Step {
    begin(
        name,
        Binary::Escape {
            sha256: escape_sha256,
        },
    )
}

fn begin(name: &'static str, binary: Binary) -> Step {
    let setup = || {
        crate::world::caught(|| {
            crate::world::world();
        })
    };
    begin_with(name, binary, setup, Path::new(LIVE_FORTD), dir())
}

/// [`begin`] with its machine setup, its fortd and its record directory given. An outermost step
/// runs `setup` (installing the machine) before it hashes `fortd` (SPA-702): the suite's first
/// step otherwise hashed a fortd not yet in place and recorded `""`. A setup that fails fails
/// the step at once, loudly: this panics, and the guard's `Drop` records `failed` with the
/// setup's error, never `passed`.
fn begin_with(
    name: &'static str,
    binary: Binary,
    setup: impl FnOnce() -> Result<(), String>,
    fortd: &Path,
    dir: Option<PathBuf>,
) -> Step {
    let armed = !ACTIVE.replace(true);
    let mut set_up = Ok(());
    if armed {
        HOOK.call_once(|| {
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                // The first panic is the test's; a caught restore failure must not hide it.
                let _ = PANIC.try_with(|m| {
                    if let Ok(mut m) = m.try_borrow_mut() {
                        m.get_or_insert_with(|| info.to_string());
                    }
                });
                previous(info);
            }));
        });
        BLOCKED.with(|b| b.borrow_mut().take());
        let _ = take_cleanup();
        if let Some(dir) = &dir {
            PLANNED.get_or_init(|| write_plan(dir));
        }
        set_up = setup();
        let _ = PANIC.try_with(RefCell::take);
    }
    let step = Step {
        name,
        armed,
        binary,
        start: Instant::now(),
        sha_start: sha256_file(fortd),
        fortd: fortd.to_owned(),
        dir,
    };
    if let Err(e) = set_up {
        // `step` is dropped as this unwinds, and records the failure as this step's.
        panic!("the machine could not be set up before the step: {e}");
    }
    step
}

/// Marks the running test `blocked: <reason>` (`world::pending` calls it, then panics).
pub fn block(reason: &str) {
    BLOCKED.with(|b| *b.borrow_mut() = Some(reason.to_owned()));
}

/// Records a restore that failed in the running test (an [`crate::world::Undo`] calls it).
pub fn cleanup_failed(what: &str) {
    let _ = CLEANUP.try_with(|c| c.borrow_mut().push(what.to_owned()));
}

/// The restores that failed since the last call.
pub fn take_cleanup() -> Vec<String> {
    CLEANUP.try_with(RefCell::take).unwrap_or_default()
}

impl Drop for Step {
    fn drop(&mut self) {
        // Never panics: a failure to write the record is lost, not an abort.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.record()));
    }
}

/// `result` after the step's restores: any failed restore makes the step `failed`, a `blocked:`
/// one included (the machine is not as the next step expects), and names what failed.
fn with_cleanup(result: (String, String), cleanup: &[String]) -> (String, String) {
    if cleanup.is_empty() {
        return result;
    }
    let detail = format!("{} (restore failed: {})", result.1, cleanup.join("; "));
    ("failed".to_owned(), detail)
}

impl Step {
    fn record(&mut self) {
        if !self.armed {
            return;
        }
        ACTIVE.set(false);
        let blocked = BLOCKED.with(|b| b.borrow_mut().take());
        let detail = PANIC.try_with(RefCell::take).ok().flatten();
        let result = result_of(std::thread::panicking(), blocked, detail);
        let result = with_cleanup(result, &take_cleanup());
        let end = sha256_file(&self.fortd);
        let l = line(
            self.name,
            result,
            &self.binary,
            (&self.sha_start, &end),
            self.start.elapsed(),
        );
        if let Some(dir) = &self.dir {
            let _ = std::fs::create_dir_all(dir);
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("steps.jsonl"))
            {
                let _ = std::io::Write::write_all(&mut f, format!("{l}\n").as_bytes());
            }
        }
    }
}

/// `<run>/security`, when `cargo xtask e2e` set the run directory.
fn dir() -> Option<PathBuf> {
    std::env::var_os("FORT_E2E_RUN").map(|r| PathBuf::from(r).join("security"))
}

fn write_plan(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/security");
    let _ = std::fs::write(dir.join("plan.json"), plan(&planned(&root)).to_string());
}

/// A test's `result` and `detail`: a panic is `failed` unless the test said it is blocked.
pub fn result_of(
    panicked: bool,
    blocked: Option<String>,
    detail: Option<String>,
) -> (String, String) {
    match (panicked, blocked) {
        (true, Some(reason)) => (format!("blocked: {reason}"), reason),
        (true, None) => ("failed".to_owned(), detail.unwrap_or_default()),
        (false, _) => ("passed".to_owned(), String::new()),
    }
}

/// One `steps.jsonl` line.
pub fn line(
    name: &str,
    (result, detail): (String, String),
    binary: &Binary,
    (start, end): (&str, &str),
    took: Duration,
) -> Value {
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let mut l = json!({"name": name, "result": result, "detail": detail, "binary": "shipped",
        "fortd_sha256_start": start, "fortd_sha256_end": end,
        "duration_ms": u64::try_from(took.as_millis()).unwrap_or(u64::MAX), "at_ms": at});
    if let Binary::Escape { sha256 } = binary {
        l["binary"] = json!("escape-test");
        l["cfg"] = json!(ESCAPE_CFG);
        l["escape_sha256"] = json!(sha256);
    }
    l
}

/// `plan.json`'s content.
pub fn plan(names: &[String]) -> Value {
    json!({ "steps": names })
}

/// Every `#[ignore]` test of the suite in libtest's run order (sorted by `module::name`), as
/// short names.
pub fn planned(dir: &Path) -> Vec<String> {
    let mut all = Vec::new();
    for (module, name, _) in ignored_tests(dir) {
        all.push((format!("{module}::{name}"), name));
    }
    all.sort();
    all.into_iter().map(|(_, n)| n).collect()
}

/// Every `#[ignore]` test: (module, name, whether its body begins with `step("<name>")` or
/// `escape_step("<name>", …)`).
pub fn ignored_tests(dir: &Path) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for path in entries.flatten().map(|e| e.path()) {
        let module = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            if !l.trim_start().starts_with("#[ignore") {
                continue;
            }
            let Some((at, name)) = lines.iter().enumerate().skip(i).find_map(|(j, l)| {
                let rest = l.trim_start().strip_prefix("fn ")?;
                Some((j, rest.split('(').next()?.to_owned()))
            }) else {
                continue;
            };
            let first = lines.get(at + 1).map_or("", |l| l.trim());
            let takes = first.contains(&format!("step(\"{name}\""));
            out.push((module.to_owned(), name, takes));
        }
    }
    out
}

/// sha256 of a file, or `""` when it cannot be read.
pub fn sha256_file(path: &Path) -> String {
    std::process::Command::new("sha256sum")
        .arg(path)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split_whitespace()
                .next()
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

#[test]
fn the_plan_lists_every_machine_test_once_and_each_takes_its_step() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/security");
    let names = planned(&dir);
    assert!(names.len() > 60, "{names:?}");
    let unique: std::collections::BTreeSet<&String> = names.iter().collect();
    assert_eq!(unique.len(), names.len(), "a short name twice in the plan");
    assert_eq!(
        plan(&names)["steps"].as_array().map(Vec::len),
        Some(names.len())
    );
    assert!(plan(&names).as_object().is_some_and(|o| o.len() == 1));
    let missing: Vec<_> = ignored_tests(&dir)
        .into_iter()
        .filter(|t| !t.2)
        .map(|t| t.1)
        .collect();
    assert!(
        missing.is_empty(),
        "tests without their step(..): {missing:?}"
    );
}

#[test]
fn a_failed_restore_fails_the_step_even_a_blocked_one() {
    let blocked = ("blocked: no path".to_owned(), "no path".to_owned());
    let got = with_cleanup(blocked.clone(), &["agent release".to_owned()]);
    assert_eq!(got.0, "failed");
    assert!(got.1.contains("restore failed: agent release"), "{got:?}");
    let passed = ("passed".to_owned(), String::new());
    assert_eq!(with_cleanup(passed, &["x".to_owned()]).0, "failed");
    assert_eq!(with_cleanup(blocked.clone(), &[]), blocked);
}

#[test]
fn the_escape_line_names_its_build_and_a_pending_test_is_blocked() {
    let l = line(
        "tru_003_probe_detects_escape",
        result_of(false, None, None),
        &Binary::Escape {
            sha256: "ee".to_owned(),
        },
        ("aa", "aa"),
        Duration::from_millis(5),
    );
    assert_eq!(l["binary"], "escape-test");
    assert_eq!(l["cfg"], "test_probe_escape");
    assert_eq!(l["escape_sha256"], "ee");
    assert_eq!(
        (
            l["fortd_sha256_start"].as_str(),
            l["fortd_sha256_end"].as_str()
        ),
        (Some("aa"), Some("aa"))
    );
    assert_eq!(l["result"], "passed");
    let shipped = line(
        "x",
        result_of(true, None, Some("boom".into())),
        &Binary::Shipped,
        ("a", "b"),
        Duration::ZERO,
    );
    assert_eq!(
        (shipped["binary"].as_str(), shipped["result"].as_str()),
        (Some("shipped"), Some("failed"))
    );
    assert!(shipped.get("cfg").is_none() && shipped.get("escape_sha256").is_none());
    let blocked = result_of(true, Some("threat 13: the gate half".into()), None);
    assert_eq!(blocked.0, "blocked: threat 13: the gate half");
}

/// A fresh, empty scratch directory for one test.
#[cfg(test)]
fn scratch(test: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("steplog-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[cfg(test)]
fn lines_in(dir: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(dir.join("steps.jsonl")).unwrap();
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// SPA-702 (release dry run 45816219693): the suite's first step hashes fortd only once the
/// machine is installed, so its start hash is the installed fortd's, never `""`.
#[test]
fn the_first_step_hashes_fortd_after_the_machine_is_installed() {
    let d = scratch("installed");
    let fortd = d.join("fortd");
    let install = || std::fs::write(&fortd, b"shipped fortd").map_err(|e| e.to_string());
    drop(begin_with(
        "first",
        Binary::Shipped,
        install,
        &fortd,
        Some(d.clone()),
    ));
    let l = lines_in(&d);
    assert_eq!(l.len(), 1, "{l:?}");
    let start = l[0]["fortd_sha256_start"].as_str().unwrap_or_default();
    assert_eq!(start.len(), 64, "the installed fortd's sha256: {l:?}");
    assert_eq!(l[0]["fortd_sha256_end"].as_str(), Some(start));
    assert_eq!(l[0]["result"], "passed");
}

/// A machine that cannot be set up fails the step that tried, with its own `failed` record.
#[test]
fn a_failed_setup_fails_its_step_loudly_and_records_it() {
    let d = scratch("setup-failed");
    let fortd = d.join("fortd");
    let broken = || Err("world setup failed at the fakes: no port".to_owned());
    let ran = std::panic::catch_unwind(|| {
        let _step = begin_with("first", Binary::Shipped, broken, &fortd, Some(d.clone()));
    });
    assert!(ran.is_err(), "a failed setup panics");
    let l = lines_in(&d);
    assert_eq!(l.len(), 1, "{l:?}");
    assert_eq!(l[0]["result"], "failed");
    let detail = l[0]["detail"].as_str().unwrap_or_default();
    assert!(
        detail.contains("world setup failed at the fakes: no port"),
        "{detail}"
    );
}

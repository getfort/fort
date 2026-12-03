//! What keeps the lifecycle commands safe from each other and from an interruption (design/11
//! §3.15): one exclusive lock for `up`, `upgrade`, `--rollback`, `backup` and `uninstall`, a refusal
//! while an interrupted `fort up` is unfinished (`up.pending`), and signal deferral while
//! services are stopped and files are being swapped.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use super::fsops::PENDING;
use super::keys::Layout;
use super::up::{StepReport, UpCtx, UpError, UpOptions};

/// The lock file (root 0600); its parent is the backups directory `fort up` creates.
pub const LOCK: &str = "/var/backups/fort/.lifecycle.lock";

/// Held while a lifecycle command runs; dropping it releases the lock.
#[derive(Debug)]
pub struct Lock(#[allow(dead_code, reason = "held for its drop: closing it unlocks")] File);

impl Lock {
    /// Takes the lock without waiting. Held elsewhere is "another lifecycle command is
    /// running"; an unfinished `fort up` refuses too, unless `allow_up_pending`.
    pub fn take(layout: &Layout, allow_up_pending: bool) -> Result<Self, UpError> {
        let path = layout.path(LOCK);
        if let Some(dir) = path.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| UpError::Failed(format!("{}: {e}", dir.display())))?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(super::oflag::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| UpError::Failed(format!("{}: {e}", path.display())))?;
        file.try_lock().map_err(|_| {
            UpError::Failed(
                "another `fort up`, `upgrade`, `backup`, `uninstall` or local-account command is running; try again when it ends"
                    .into(),
            )
        })?;
        if !allow_up_pending && layout.path(PENDING.path).exists() {
            return Err(UpError::Failed(
                "an interrupted `fort up` is unfinished; run `sudo fort up` first".into(),
            ));
        }
        Ok(Self(file))
    }
}

/// `fort up` under the lock (an unfinished `up.pending` is its own to finish), so it never
/// rewrites keys, files or services while a backup, restore, upgrade or uninstall runs, nor
/// after a restore that was killed before it finished or reverted. A dry run, or one without
/// root (which `up` refuses), takes no lock and changes nothing.
pub fn up_locked(
    ctx: &UpCtx<'_>,
    opts: &UpOptions,
    out: &mut dyn std::io::Write,
) -> Result<Vec<StepReport>, UpError> {
    let lock = (ctx.sys.euid() == 0 && !opts.dry_run)
        .then(|| Lock::take(&ctx.layout, true))
        .transpose()?;
    // A killed restore's guards keep the services down; `up` would only add an `up.pending`
    // that then blocks the revert.
    if lock.is_some() {
        let left = super::backup::journal::unfinished(&ctx.layout)
            .map_err(|e| UpError::Failed(e.to_string()))?;
        if let Some(j) = left.first() {
            return Err(UpError::Failed(format!(
                "an interrupted `fort backup restore` is unfinished ({}); run `sudo fort backup restore --revert-unfinished` first",
                j.display()
            )));
        }
    }
    super::up::up(ctx, opts, out)
}

/// Set while a critical section runs: the top level does not end the process on Ctrl-C then.
static CRITICAL: AtomicBool = AtomicBool::new(false);
/// A SIGINT or SIGTERM arrived during a critical section; the command exits 130 after it.
static DEFERRED: AtomicBool = AtomicBool::new(false);

/// Whether a critical section is running (read by `run_interruptible` on Ctrl-C).
pub fn in_critical() -> bool {
    CRITICAL.load(Ordering::SeqCst)
}

/// Records a signal that arrived during a critical section.
pub fn defer() {
    DEFERRED.store(true, Ordering::SeqCst);
}

/// Whether a signal was deferred (the command then exits 130 once it is safe).
pub fn deferred() -> bool {
    DEFERRED.load(Ordering::SeqCst)
}

/// From the services' stop to the end of the run, or through restore's moves: SIGHUP is
/// ignored, SIGINT and SIGTERM are recorded and acted on at the end, so no interruption
/// leaves the host half-swapped. Dropping it ends the section.
#[derive(Debug)]
pub struct Critical(());

impl Critical {
    /// Enters a critical section. The handlers are installed once per process, on `rt`.
    pub fn enter(rt: &tokio::runtime::Handle) -> Result<Self, UpError> {
        static INSTALLED: OnceLock<Result<(), String>> = OnceLock::new();
        let installed = INSTALLED.get_or_init(|| install(rt));
        if let Err(e) = installed {
            return Err(UpError::Failed(format!("cannot hold signals: {e}")));
        }
        CRITICAL.store(true, Ordering::SeqCst);
        Ok(Self(()))
    }
}

impl Drop for Critical {
    fn drop(&mut self) {
        CRITICAL.store(false, Ordering::SeqCst);
    }
}

/// SIGTERM and SIGHUP handlers: once registered, neither ends the process. SIGTERM outside a
/// critical section is still honoured by exiting with 143.
fn install(rt: &tokio::runtime::Handle) -> Result<(), String> {
    use tokio::signal::unix::{SignalKind, signal};
    let _guard = rt.enter();
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    rt.spawn(async move {
        loop {
            tokio::select! {
                _ = term.recv() => {
                    if in_critical() {
                        defer();
                    } else {
                        std::process::exit(143);
                    }
                }
                // Ignored: an ssh drop must not stop an upgrade half way.
                _ = hup.recv() => {}
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_is_exclusive_and_up_pending_refuses() {
        let root = std::env::temp_dir().join(format!("fort-lifecycle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let layout = Layout::new(&root);
        let held = Lock::take(&layout, false).unwrap();
        assert!(
            Lock::take(&layout, false).is_err(),
            "a second taker refuses"
        );
        drop(held);
        let again = Lock::take(&layout, false).unwrap();
        drop(again);
        let pending = layout.path(PENDING.path);
        std::fs::create_dir_all(pending.parent().unwrap()).unwrap();
        std::fs::write(&pending, b"{}").unwrap();
        assert!(Lock::take(&layout, false).is_err(), "up.pending refuses");
        assert!(Lock::take(&layout, true).is_ok(), "unless allowed");
        // The lock file is never followed through a symlink.
        let lock = layout.path(LOCK);
        std::fs::remove_file(&lock).unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), &lock).unwrap();
        assert!(Lock::take(&layout, true).is_err());
        assert!(!root.join("elsewhere").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn critical_section_flags() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(!in_critical());
        let section = Critical::enter(rt.handle()).unwrap();
        assert!(in_critical());
        drop(section);
        assert!(!in_critical());
    }
}

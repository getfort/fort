//! `fortd`, the Fort daemon. Composition only (ARC-004): it wires the crates together in one
//! tokio runtime (design/06 §3.1–§3.3).
//!
//! It loads and validates the configuration (exit 78 on any error, OPS-018), starts every
//! component in design/06 §3.2's order (`startup`), waits for SIGTERM or SIGINT, then stops in
//! §3.3's order (`shutdown`). Exit 0 after a clean stop, 75 for a held instance lock, 78 for the
//! configuration, keys or migrations, and 1 for anything else.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod keys;
mod notify;
mod shutdown;
mod startup;
mod tasks;
#[cfg(test)]
mod test_ports;
mod watchdog;
mod wiring;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use fort_notify_slack::SLACK_CLIENT_LOG_TARGETS;
use fort_toolhost::container::bollard::DOCKER_CLIENT_LOG_TARGETS;
use tracing::Level;
use tracing_subscriber::{filter::Targets, layer::SubscriberExt, util::SubscriberInitExt};

/// The global allocator (SPA-672). musl's own has a single lock: under ENF-009's reference load
/// the static fortd spent about 38 % of its CPU there and missed the 20 ms p99 by three orders of
/// magnitude. `secure` (the workspace pin) adds guard pages and encoded free lists to the process
/// that holds approvals, grants and the ledger, for about 0.6 ms of p99.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// systemd's `ExecStart=… fortd --config /etc/fort/fortd.toml` (design/11 §3.7.1).
const DEFAULT_CONFIG: &str = "/etc/fort/fortd.toml";

/// The most worker threads `daemon.worker_threads = 0` ("automatic") resolves to.
const MAX_AUTO_WORKERS: usize = 8;

/// The stack of every runtime thread (workers and the blocking pool), set rather than left to
/// tokio's 2 MiB default: Cedar's compile, validation and evaluation recurse, and refuse with
/// "recursion limit reached" under 100 KB of headroom (SPA-671). 8 MiB is glibc's main-thread
/// default, which Fort's policies are qualified under; it is address space, touched only as used.
const THREAD_STACK: usize = 8 * 1024 * 1024;

fn main() -> ExitCode {
    // JSON on stderr; the Docker and Slack caps hold (SEC-002).
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_writer(std::io::stderr)
        .finish()
        .with(log_filter())
        .init();
    let Some(path) = config_path(std::env::args_os().skip(1)) else {
        log_error("usage: fortd [--config <path>]", &"");
        return ExitCode::from(2);
    };
    let config = match fort_config::load(&path) {
        Ok(config) => Arc::new(config),
        Err(e) => {
            log_error("configuration invalid", &format!("{}: {e}", path.display()));
            return ExitCode::from(e.exit_code());
        }
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers(config.daemon.worker_threads))
        .thread_stack_size(THREAD_STACK)
        .enable_all()
        .build();
    match runtime {
        Ok(rt) => {
            let bound = config.daemon.shutdown_timeout.get();
            let (code, within) = on_worker(&rt, run(config)).unwrap_or_else(|e| {
                log_error("the daemon task failed", &e);
                (ExitCode::from(1), bound)
            });
            finish(rt, within);
            code
        }
        Err(e) => {
            log_error("cannot start the async runtime", &e);
            ExitCode::from(1)
        }
    }
}

/// `0` is automatic: the available parallelism, at most 8 and at least 1; tokio panics on 0.
fn workers(configured: u32) -> usize {
    match usize::try_from(configured) {
        Ok(n) if n > 0 => n,
        _ => std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .clamp(1, MAX_AUTO_WORKERS),
    }
}

/// Runs `fut` on one of `rt`'s worker threads and waits for it, never on this (the main) thread.
/// On musl the main thread's stack is reported as only its mapped part, so Cedar's stack guard
/// refuses every policy load there ("recursion limit reached"), and the static fortd could not
/// load its active bundle at start-up (SPA-671). A worker's stack bounds are known.
fn on_worker<F>(rt: &tokio::runtime::Runtime, fut: F) -> Result<F::Output, tokio::task::JoinError>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    rt.block_on(rt.spawn(fut))
}

/// Shuts the runtime down within `within`: dropping it would wait without bound for blocking
/// jobs still running (a policy compile, a file read), past `daemon.shutdown_timeout`.
fn finish(rt: tokio::runtime::Runtime, within: Duration) {
    rt.shutdown_timeout(within);
}

/// Starts, waits for SIGTERM or SIGINT, stops; with how long the runtime may take to wind down.
async fn run(config: Arc<fort_config::DaemonConfig>) -> (ExitCode, Duration) {
    let bound = config.daemon.shutdown_timeout.get();
    let Some(opts) = startup::StartOptions::production() else {
        log_error("cannot determine the effective user", &"");
        return (ExitCode::from(1), bound);
    };
    let running = match startup::start(config.clone(), opts).await {
        Ok(r) => r,
        Err(f) => return (ExitCode::from(f.exit), bound),
    };
    let cause = tasks::signals(
        running.reload.clone(),
        &running.interceptor,
        config,
        running.owners,
    )
    .await;
    let cause = match cause {
        Ok(c) => c,
        Err(e) => {
            log_error("signal handlers unavailable; stopping", &e);
            fort_core::ledger::payload::StopCause::Sigterm
        }
    };
    let end = shutdown::run(running, cause).await;
    let left = end.saturating_duration_since(std::time::Instant::now());
    (ExitCode::SUCCESS, left)
}

fn log_error(message: &str, error: &dyn std::fmt::Display) {
    tracing::error!(error = %error, "{message}");
}

/// INFO by default; the Docker and Slack client stacks at most WARN, since at DEBUG and TRACE
/// they log request bodies, the Socket Mode ticket and messages that carry secrets (SEC-002).
fn log_filter() -> Targets {
    let capped = DOCKER_CLIENT_LOG_TARGETS
        .iter()
        .chain(SLACK_CLIENT_LOG_TARGETS)
        .map(|t| (*t, Level::WARN));
    Targets::new()
        .with_default(Level::INFO)
        .with_targets(capped)
}

/// `--config <path>` or `--config=<path>`; the default path when absent; `None` on anything
/// else.
fn config_path(mut args: impl Iterator<Item = std::ffi::OsString>) -> Option<PathBuf> {
    let Some(first) = args.next() else {
        return Some(PathBuf::from(DEFAULT_CONFIG));
    };
    let path = match first.to_str() {
        Some("--config") => PathBuf::from(args.next()?),
        Some(s) => PathBuf::from(s.strip_prefix("--config=")?),
        None => return None,
    };
    args.next().is_none().then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_daemon_runs_on_a_worker_thread() {
        // SPA-671: never on the calling (main) thread, whose stack musl does not report.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let caller = std::thread::current().id();
        let ran_on = on_worker(&rt, async { std::thread::current().id() }).unwrap();
        assert_ne!(ran_on, caller);
    }

    #[test]
    fn runtime_teardown_is_bounded() {
        // Gate 3 round 6: a blocking job still running at exit does not hold the process.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        rt.spawn_blocking(|| std::thread::sleep(Duration::from_secs(30)));
        let started = std::time::Instant::now();
        finish(rt, Duration::from_millis(100));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "teardown waited for the job"
        );
    }

    // contract: ENF-009
    #[test]
    fn the_global_allocator_is_mimalloc() {
        // SPA-672: with musl's single-lock allocator the static fortd missed the p99 budget. A
        // compile-time check: this stops compiling if `GLOBAL` is any other allocator.
        fn is_mimalloc(_: &'static mimalloc::MiMalloc) {}
        is_mimalloc(&GLOBAL);
    }

    #[test]
    fn worker_count_resolves_automatic() {
        assert!((1..=MAX_AUTO_WORKERS).contains(&workers(0)));
        assert_eq!(workers(3), 3);
        assert_eq!(workers(16), 16);
    }

    // contract: SEC-002
    #[test]
    fn docker_client_payload_logs_suppressed() {
        let f = log_filter();
        assert!(f.would_enable("fortd", &Level::INFO));
        let f = f.with_default(Level::TRACE); // the cap holds even under a TRACE default
        assert!(f.would_enable("fortd", &Level::TRACE));
        for target in DOCKER_CLIENT_LOG_TARGETS
            .iter()
            .chain(SLACK_CLIENT_LOG_TARGETS)
        {
            let module = format!("{target}::docker");
            for t in [*target, module.as_str()] {
                assert!(!f.would_enable(t, &Level::DEBUG), "{t} at DEBUG");
                assert!(!f.would_enable(t, &Level::TRACE), "{t} at TRACE");
                assert!(f.would_enable(t, &Level::WARN), "{t} at WARN");
            }
        }
    }
}

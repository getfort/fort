//! `enf_009_bench` (design/02 §13.3, ENF-009): the real gate behind the real middleware shell,
//! driven over TLS as OpenShell's supervisor does, by an open-loop load of 20 sandboxes at 200
//! calls per second each. 70 % of the calls are reads the policy allows; 30 % are restarts, an
//! `ask` each sandbox's `run` grant allows. Latency runs from each call's scheduled time to its
//! answer, so a slow answer also counts against the calls queued behind it.
//!
//! The gate and its shell run on their own runtime and the load on another, as in fortd, where
//! each supervisor is a separate process: the load's timers, spawns and TLS clients never share
//! the gate's workers (SPA-672). Both use every CPU.
//!
//! Before the load, each call is sent alone 200 times in a row: a fixed delay per answer shows
//! there, where no queue can explain it (SPA-672). After the report, reads and restarts get their
//! own p99, since restarts queue on one connection per sandbox.
//!
//! `FORT_BENCH_SECS` (1..=600, default 30) sets the length; `FORT_BENCH_JSON=<path>` also writes
//! the report as JSON; `FORT_BENCH_ENFORCE=1` exits 2 when p99 is 20 ms or more, and refuses to
//! run on fewer than 4 CPUs. Any failed or wrong call, or a setup error, exits 1.

mod support;

/// fortd's allocator (`bins/fortd/src/main.rs`), so the bench measures what ships (SPA-672).
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use fort_testkit::supervisor::MiddlewareClient;
use tokio::sync::{Mutex, mpsc};
use tokio::time::Instant;

use support::stats::{Pace, Report, check_cpus, ms, percentile, verdict};
use support::world::{Sandbox, World};

/// The load (design/02 §13.3).
struct Load {
    sandboxes: usize,
    /// Calls per second per sandbox.
    rate: u32,
    secs: u64,
    /// Connections per sandbox: one for its restarts, the rest for its reads.
    conns: usize,
}

impl Load {
    fn from_env() -> Result<Self, String> {
        let secs = match std::env::var("FORT_BENCH_SECS") {
            Err(_) => 30,
            Ok(s) => s
                .parse::<u64>()
                .ok()
                .filter(|n| (1..=600).contains(n))
                .ok_or_else(|| format!("FORT_BENCH_SECS={s}: must be 1 to 600"))?,
        };
        Ok(Self {
            sandboxes: 20,
            rate: 200,
            secs,
            conns: 8,
        })
    }
}

/// Call `k` of a sandbox is a restart (an ask) when `k % 10` is 0, 3 or 6: 30 %, spread evenly.
fn is_ask(k: u64) -> bool {
    matches!(k % 10, 0 | 3 | 6)
}

/// One answered call: whether it was a restart, its latency, and its reason code when it was
/// not the expected allow.
struct Sample {
    ask: bool,
    latency: Duration,
    wrong: Option<String>,
}

type Conn = Arc<Mutex<MiddlewareClient>>;

/// Sends one call at its slot `due` and checks that it was allowed.
async fn one(conn: Conn, s: Arc<Sandbox>, ask: bool, due: Instant) -> Sample {
    let call = if ask { &s.restart } else { &s.read };
    let out = conn.lock().await.evaluate(Some(&s.token), call).await;
    let latency = Instant::now().saturating_duration_since(due);
    let wrong = match out {
        Ok(o) if o.allow => None,
        Ok(o) => Some(o.reason_code),
        Err(e) => Some(format!("rpc:{}", e.code)),
    };
    Sample {
        ask,
        latency,
        wrong,
    }
}

/// How many calls of each kind [`idle`] sends.
const IDLE_CALLS: usize = 200;

/// The median answer time of a read and of a restart, each sent alone, one after another, on one
/// connection of the first sandbox.
async fn idle(world: &World) -> Result<(Duration, Duration), String> {
    let conn = connect(world, 1).await?.pop().ok_or("no connection")?;
    let s = world.sandboxes.first().ok_or("no sandbox")?;
    let mut medians = [Duration::ZERO; 2];
    for (ask, median) in [false, true].into_iter().zip(&mut medians) {
        let mut times = Vec::with_capacity(IDLE_CALLS);
        for _ in 0..IDLE_CALLS {
            let t = Instant::now();
            let sample = one(Arc::clone(&conn), Arc::clone(s), ask, t).await;
            if let Some(code) = sample.wrong {
                return Err(format!("idle call: {code}"));
            }
            times.push(sample.latency);
        }
        times.sort_unstable();
        *median = percentile(&times, 0.50);
    }
    Ok((medians[0], medians[1]))
}

/// The p99 of `latencies` (any order), in milliseconds.
fn p99(mut latencies: Vec<Duration>) -> String {
    latencies.sort_unstable();
    ms(percentile(&latencies, 0.99))
}

/// Opens `n` connections to the shell.
async fn connect(world: &World, n: usize) -> Result<Vec<Conn>, String> {
    let mut conns = Vec::with_capacity(n);
    for _ in 0..n {
        let c = MiddlewareClient::connect(world.addr, &world.ca_pem)
            .await
            .map_err(|e| format!("connect: {}", e.code))?;
        conns.push(Arc::new(Mutex::new(c)));
    }
    Ok(conns)
}

/// What one run found: the report, the first five wrong reason codes, and the reads' and the
/// restarts' p99.
struct Run {
    report: Report,
    codes: Vec<String>,
    reads: String,
    restarts: String,
}

/// Runs the load.
async fn drive(world: &World, load: &Load) -> Result<Run, String> {
    let pace = Pace { rate: load.rate };
    let calls = u64::from(load.rate) * load.secs;
    let (tx, rx) = mpsc::unbounded_channel::<Sample>();
    let mut pools = Vec::with_capacity(world.sandboxes.len());
    for _ in &world.sandboxes {
        pools.push(connect(world, load.conns).await?);
    }
    // Sandbox `i` starts `i / (rate × sandboxes)` s late, so the calls arrive evenly.
    let all = Pace {
        rate: load
            .rate
            .saturating_mul(u32::try_from(load.sandboxes).unwrap_or(u32::MAX)),
    };
    let start = Instant::now() + Duration::from_millis(100);
    for (i, (s, conns)) in world.sandboxes.iter().zip(pools).enumerate() {
        let (s, tx) = (Arc::clone(s), tx.clone());
        let t0 = start + all.slot(i as u64);
        tokio::spawn(async move {
            // A run grant is hidden while one of its uses is being written, so a concurrent
            // identical call would ask again (design/02 §4.5; SPA-399): each sandbox's restarts
            // share one connection, one at a time; its reads use the others.
            let Some((restarts, reads)) = conns.split_first() else {
                return;
            };
            let mut reads = reads.iter().cycle();
            for k in 0..calls {
                let conn = if is_ask(k) {
                    Some(restarts)
                } else {
                    reads.next()
                };
                let Some(conn) = conn else { return };
                let due = t0 + pace.slot(k);
                tokio::time::sleep_until(due).await;
                let (s, tx, conn) = (Arc::clone(&s), tx.clone(), Arc::clone(conn));
                tokio::spawn(async move {
                    // The receiver lives until every sender is gone.
                    let _ = tx.send(one(conn, s, is_ask(k), due).await);
                });
            }
        });
    }
    drop(tx);
    let expected = calls.saturating_mul(world.sandboxes.len() as u64);
    Ok(collect(rx, load.secs, expected).await)
}

/// Gathers every sample until the last sender is gone; a call of the `expected` that never came
/// back counts as wrong.
async fn collect(mut rx: mpsc::UnboundedReceiver<Sample>, secs: u64, expected: u64) -> Run {
    let mut latencies = Vec::new();
    let (mut reads, mut restarts) = (Vec::new(), Vec::new());
    let mut codes = Vec::new();
    let mut wrong = 0;
    while let Some(sample) = rx.recv().await {
        latencies.push(sample.latency);
        let kind = if sample.ask {
            &mut restarts
        } else {
            &mut reads
        };
        kind.push(sample.latency);
        if let Some(code) = sample.wrong {
            wrong += 1;
            if codes.len() < 5 {
                codes.push(code);
            }
        }
    }
    let report = Report::of(latencies, wrong, secs).expecting(expected);
    if report.calls < expected {
        codes.push(format!("{} calls never came back", expected - report.calls));
    }
    Run {
        report,
        codes,
        reads: p99(reads),
        restarts: p99(restarts),
    }
}

fn run() -> Result<ExitCode, String> {
    let load = Load::from_env()?;
    let enforce = std::env::var("FORT_BENCH_ENFORCE").is_ok_and(|v| v == "1");
    let cpus = std::thread::available_parallelism().map_or(0, std::num::NonZero::get);
    check_cpus(cpus, enforce)?;
    let runtime = |name: &str| {
        tokio::runtime::Builder::new_multi_thread()
            .thread_name(name)
            .enable_all()
            .build()
            .map_err(|e| format!("{name} runtime: {e}"))
    };
    let (gate, supervisors) = (runtime("gate")?, runtime("load")?);
    // Both halves run on workers, never this (main) thread: musl reports the main thread's stack
    // as only its mapped part, and Cedar's stack guard then refuses the policy load (SPA-671).
    // The shell and every task the gate spawns stay on `gate` once `build` returns.
    let world = gate
        .block_on(gate.spawn(World::build(load.sandboxes)))
        .map_err(|e| format!("bench task: {e}"))??;
    let world = Arc::new(world);
    let shared = Arc::clone(&world);
    let out = supervisors
        .block_on(supervisors.spawn(async move {
            Ok::<_, String>((idle(&shared).await?, drive(&shared, &load).await?))
        }))
        .map_err(|e| format!("bench task: {e}"));
    world.shutdown.cancel();
    let (idle, run) = out??;
    let Run {
        report,
        codes,
        reads,
        restarts,
    } = run;
    println!("gate bench: {cpus} CPUs");
    println!("  idle  read {} ms, restart {} ms", ms(idle.0), ms(idle.1));
    println!("{report}");
    println!("  p99   reads {reads} ms, restarts {restarts} ms");
    for code in &codes {
        println!("  wrong: {code}");
    }
    if let Ok(path) = std::env::var("FORT_BENCH_JSON") {
        std::fs::write(&path, report.to_json()).map_err(|e| format!("{path}: {e}"))?;
    }
    Ok(verdict(&report, enforce))
}

fn main() -> ExitCode {
    run().unwrap_or_else(|e| {
        eprintln!("gate bench: {e}");
        ExitCode::FAILURE
    })
}

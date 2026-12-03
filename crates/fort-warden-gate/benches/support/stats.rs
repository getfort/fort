//! The bench's pure parts: pacing, percentiles, the report and its exit code (ENF-009).

use std::fmt;
use std::process::ExitCode;
use std::time::Duration;

/// The p99 budget (ENF-009).
pub const BUDGET: Duration = Duration::from_millis(20);

/// The fewest CPUs an enforcing run accepts. The gate and the 20 simulated supervisors share them,
/// about 2.8 CPUs at the reference load, so on 2 the result measures the machine (SPA-672).
pub const MIN_CPUS: usize = 4;

/// `Err` (a setup error, never a verdict) when an enforcing run has fewer than [`MIN_CPUS`].
pub fn check_cpus(cpus: usize, enforce: bool) -> Result<(), String> {
    if enforce && cpus < MIN_CPUS {
        return Err(format!(
            "FORT_BENCH_ENFORCE=1 needs at least {MIN_CPUS} CPUs and this machine has {cpus}: \
             the gate and its load share them (SPA-672)"
        ));
    }
    Ok(())
}

/// An open-loop schedule: call `k` is due `k / rate` after the start.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// Calls per second, at least 1.
    pub rate: u32,
}

impl Pace {
    /// When call `k` is due, from the start.
    pub fn slot(self, k: u64) -> Duration {
        let nanos = u128::from(k) * 1_000_000_000 / u128::from(self.rate.max(1));
        Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }
}

/// The nearest-rank `q` percentile (`0 < q <= 1`) of `sorted` (ascending); zero when empty.
pub fn percentile(sorted: &[Duration], q: f64) -> Duration {
    let n = sorted.len();
    if n == 0 {
        return Duration::ZERO;
    }
    // Nearest rank: the smallest value with at least `q` of the samples at or below it.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "a rank between 1 and n, n far below 2^52"
    )]
    let rank = (q * n as f64).ceil() as usize;
    let index = rank.clamp(1, n) - 1;
    sorted.get(index).copied().unwrap_or(Duration::ZERO)
}

/// What one run measured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Calls answered or failed.
    pub calls: u64,
    /// Calls that failed or came back with another verdict.
    pub wrong: u64,
    /// Median latency, from each call's scheduled time to its answer.
    pub p50: Duration,
    /// 99th percentile.
    pub p99: Duration,
    /// Slowest.
    pub max: Duration,
    /// The load's length.
    pub secs: u64,
}

impl Report {
    /// The report of `latencies` (any order), `wrong` of them failed, over `secs`.
    pub fn of(mut latencies: Vec<Duration>, wrong: u64, secs: u64) -> Self {
        latencies.sort_unstable();
        Self {
            calls: latencies.len() as u64,
            wrong,
            p50: percentile(&latencies, 0.50),
            p99: percentile(&latencies, 0.99),
            max: latencies.last().copied().unwrap_or(Duration::ZERO),
            secs,
        }
    }

    /// Counts each of `expected` calls that never came back as wrong (a call task that panicked
    /// drops its sample), so a run that lost calls never passes.
    pub fn expecting(mut self, expected: u64) -> Self {
        let missing = expected.saturating_sub(self.calls);
        self.wrong = self.wrong.saturating_add(missing);
        self
    }

    /// Whether p99 is at or over the budget.
    pub fn over(&self) -> bool {
        self.p99 >= BUDGET
    }

    /// One flat JSON object: `calls`, `wrong`, `p50_ms`, `p99_ms`, `max_ms` (milliseconds,
    /// three decimals) and `secs`, which `bench.yml` reads.
    pub fn to_json(&self) -> String {
        format!(
            r#"{{"calls":{},"wrong":{},"p50_ms":{},"p99_ms":{},"max_ms":{},"secs":{}}}"#,
            self.calls,
            self.wrong,
            ms(self.p50),
            ms(self.p99),
            ms(self.max),
            self.secs
        )
    }
}

/// `d` in milliseconds with three decimals.
pub fn ms(d: Duration) -> String {
    format!("{}.{:03}", d.as_micros() / 1000, d.as_micros() % 1000)
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rate = self.calls / self.secs.max(1);
        writeln!(
            f,
            "gate bench (ENF-009): {} calls in {} s ({rate}/s)",
            self.calls, self.secs
        )?;
        writeln!(f, "  p50   {} ms", ms(self.p50))?;
        writeln!(f, "  p99   {} ms (budget {} ms)", ms(self.p99), ms(BUDGET))?;
        writeln!(f, "  max   {} ms", ms(self.max))?;
        write!(f, "  wrong {}", self.wrong)?;
        if self.over() {
            write!(f, "\n  over the 20 ms budget (ENF-009)")?;
        }
        Ok(())
    }
}

/// The exit code: 1 when any call was wrong, else 2 when `enforce` and p99 is over budget,
/// else 0.
pub fn verdict(report: &Report, enforce: bool) -> ExitCode {
    if report.wrong > 0 {
        ExitCode::from(1)
    } else if enforce && report.over() {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

//! Waiting for fortd to be ready (OPS-003): `/readyz` answers 200 on the API listener once
//! start-up has finished. `fort up` returns when the unit is started, not when the daemon has
//! finished starting, so a suite waits here before it asks anything of the API, and a daemon
//! that never gets ready fails the run at once with its own journal instead of a later,
//! unrelated error.

use std::process::Command;
use std::time::{Duration, Instant};

/// fortd's `/readyz`: the API listener (`api.listen`, `127.0.0.1:7443` since `fort up` is run
/// with `--api-addr 127.0.0.1`), over TLS with the install's own certificate. (The metrics port
/// `7449` serves Prometheus text only.)
pub const READYZ_URL: &str = "https://127.0.0.1:7443/readyz";

/// The `curl` arguments that print only the HTTP status of `url`; `-k` because the API's
/// certificate is Fort's own, which this call is not there to judge.
#[must_use]
pub fn curl_args(url: &str) -> Vec<String> {
    [
        "-sk",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "--max-time",
        "5",
        url,
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The status in what `curl -w %{http_code}` printed; `000` is curl's "no HTTP answer".
///
/// # Errors
/// The text is not a status, or is `000`.
pub fn code_of(printed: &str) -> Result<u16, String> {
    match printed.trim().parse::<u16>() {
        Ok(0) => Err("no HTTP answer (curl printed 000)".to_owned()),
        Ok(code) => Ok(code),
        Err(_) => Err(format!("not an HTTP status: {printed:?}")),
    }
}

/// `GET url` through `curl`: the status code, or why there was none.
///
/// # Errors
/// `curl` could not run, could not connect, or printed no status.
pub fn readyz(url: &str) -> Result<u16, String> {
    let out = Command::new("curl")
        .args(curl_args(url))
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    let printed = String::from_utf8_lossy(&out.stdout).into_owned();
    code_of(&printed).map_err(|why| {
        let stderr = String::from_utf8_lossy(&out.stderr);
        format!("{url}: {why} {}", stderr.trim())
            .trim_end()
            .to_owned()
    })
}

/// Polls `probe` every `every` until it answers 200 or `limit` passes.
///
/// # Errors
/// The last answer (a status or an error) and `journal()`'s text, when `limit` passed first.
pub fn wait_until(
    limit: Duration,
    every: Duration,
    mut probe: impl FnMut() -> Result<u16, String>,
    journal: impl FnOnce() -> String,
) -> Result<(), String> {
    let start = Instant::now();
    loop {
        let last = match probe() {
            Ok(200) => return Ok(()),
            Ok(status) => format!("/readyz answered {status}"),
            Err(why) => why,
        };
        if start.elapsed() >= limit {
            return Err(format!(
                "fortd was not ready within {limit:?} (last: {last})\n--- fortd journal ---\n{}",
                journal()
            ));
        }
        std::thread::sleep(every);
    }
}

#[cfg(test)]
#[path = "ready_tests.rs"]
mod tests;

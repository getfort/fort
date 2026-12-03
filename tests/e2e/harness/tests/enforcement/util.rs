//! Small helpers every part of the suite uses: the error type, bounded waits on the wall clock,
//! host commands, fresh random markers and base64.

use std::fmt::Display;
use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The egress guard's nftables table, which `cargo xtask e2e` creates (`xtask/src/e2e/guard.rs`
/// `TABLE`). The suites add Fort's accounts to its `guarded_uids` set; the three e2e suites share
/// this one name (`guard_tests.rs` keeps it equal to the runner's).
pub const GUARD_TABLE: &str = "fort_e2e";

/// A step's error: what failed and the last observation, never a secret.
pub type Res<T> = Result<T, String>;

/// Adds what was being done to an error.
pub trait Context<T> {
    /// The error, prefixed with `what`.
    fn ctx(self, what: &str) -> Res<T>;
}

impl<T, E: Display> Context<T> for Result<T, E> {
    fn ctx(self, what: &str) -> Res<T> {
        self.map_err(|e| format!("{what}: {e}"))
    }
}

impl<T> Context<T> for Option<T> {
    fn ctx(self, what: &str) -> Res<T> {
        self.ok_or_else(|| format!("{what}: nothing found"))
    }
}

/// Fails with `what` unless `cond` holds.
pub fn ensure(cond: bool, what: impl Into<String>) -> Res<()> {
    if cond { Ok(()) } else { Err(what.into()) }
}

/// Milliseconds since the epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Polls `probe` every `every` until it gives `Some`, or fails at `limit` with `what` and the
/// last observation. E2e only: the real system has no injected clock.
pub fn wait_until<T>(
    limit: Duration,
    what: &str,
    mut probe: impl FnMut() -> Result<Option<T>, String>,
) -> Res<T> {
    let start = Instant::now();
    let mut last = String::from("no observation");
    loop {
        match probe() {
            Ok(Some(v)) => return Ok(v),
            Ok(None) => {}
            Err(e) => last = e,
        }
        if start.elapsed() >= limit {
            return Err(format!(
                "timed out after {limit:?} waiting for {what}; last: {last}"
            ));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Polls `state` until it ends with `want` (`…_READY`, `…_RUNNING`), or fails at `limit` with
/// the last state seen.
pub fn wait_state(
    limit: Duration,
    what: &str,
    want: &str,
    mut state: impl FnMut() -> Res<String>,
) -> Res<()> {
    wait_until(limit, what, || {
        let s = state()?;
        if s.ends_with(want) {
            Ok(Some(()))
        } else {
            Err(format!("state {s}"))
        }
    })
}

/// A host command's output (unguarded: the test observes, it is not observed).
pub fn run(program: &str, args: &[&str]) -> Res<Output> {
    Command::new(program)
        .args(args)
        .output()
        .ctx(&format!("run {program}"))
}

/// A host command's output; a failing exit is an error with its stderr. Use it wherever the
/// output is evidence: a command that failed must never read as one that found nothing.
pub fn checked(program: &str, args: &[&str]) -> Res<Output> {
    let out = run(program, args)?;
    if out.status.success() {
        Ok(out)
    } else {
        Err(format!(
            "{program} {}: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// A host command's stdout; a failing exit is an error with its stderr.
pub fn stdout(program: &str, args: &[&str]) -> Res<String> {
    checked(program, args).map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `argv` with `input` on its stdin; the output.
pub fn with_stdin(argv: &[String], input: &[u8]) -> Res<Output> {
    let (program, rest) = argv.split_first().ctx("an empty command")?;
    let mut child = Command::new(program)
        .args(rest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ctx(&format!("spawn {program}"))?;
    child
        .stdin
        .take()
        .ctx("child stdin")?
        .write_all(input)
        .ctx("write stdin")?;
    child.wait_with_output().ctx("wait")
}

/// `n` fresh random bytes as lowercase hex, from the kernel.
pub fn random_hex(n: usize) -> Res<String> {
    let mut buf = vec![0u8; n];
    let mut f = std::fs::File::open("/dev/urandom").ctx("open /dev/urandom")?;
    std::io::Read::read_exact(&mut f, &mut buf).ctx("read /dev/urandom")?;
    Ok(buf.iter().fold(String::with_capacity(n * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    }))
}

/// Standard base64 (with or without padding); anything else is an error.
pub fn b64decode(text: &str) -> Res<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text
        .bytes()
        .filter(|c| !c.is_ascii_whitespace() && *c != b'=')
    {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(format!("not base64: byte {c}")),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap_or(0));
        }
    }
    Ok(out)
}

/// Whether `haystack` contains `needle` (an empty needle is never "found").
pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// The first value under any of `keys`, anywhere in `v` (proto JSON may name a field in
/// `camelCase` or `snake_case`).
pub fn find<'a>(v: &'a serde_json::Value, keys: &[&str]) -> Option<&'a serde_json::Value> {
    match v {
        serde_json::Value::Object(map) => keys
            .iter()
            .find_map(|k| map.get(*k))
            .or_else(|| map.values().find_map(|c| find(c, keys))),
        serde_json::Value::Array(items) => items.iter().find_map(|c| find(c, keys)),
        _ => None,
    }
}

/// [`find`] as a string.
pub fn find_str<'a>(v: &'a serde_json::Value, keys: &[&str]) -> Option<&'a str> {
    find(v, keys).and_then(serde_json::Value::as_str)
}

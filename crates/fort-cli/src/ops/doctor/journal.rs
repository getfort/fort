//! A bounded `journalctl` read for the doctor checks (D04, D20): the query names the lines it
//! needs and how many, and the runner keeps only those, so a busy host's journal never fails a
//! check by its size. A read that cannot be made is an error that says so.

use crate::ops::sys::{Cmd, Sys, bin};

/// The most matching lines a check asks `journalctl` for (the newest; `--grep` filters first).
pub const MAX_LINES: &str = "2000";

/// The last hour of `unit`'s journal, only the lines that hold `pattern` (a literal with no
/// regex metacharacter), message text only, at most [`MAX_LINES`] of them.
pub fn query<'a>(unit: &'a str, pattern: &'a str) -> [&'a str; 12] {
    [
        "-u",
        unit,
        "--since",
        "-1h",
        "--no-pager",
        "--output",
        "cat",
        "--grep",
        pattern,
        "--lines",
        MAX_LINES,
        "--quiet",
    ]
}

/// Runs `args` and returns the lines that hold one of `needles`. `journalctl --grep` exits 1
/// when nothing matched, and `--quiet` keeps its "no entries" notice off stderr: exit 1 with
/// nothing on stdout *and* nothing on stderr is an empty answer. journalctl also exits 1 for
/// every failure (the journal cannot be opened, a bad pattern, no pattern support), and says
/// why on stderr; that, any other failure, a timeout, or an output the runner cannot hold is an
/// error naming `what`, never a pass. The runner's filter can empty stdout of a failed run, so
/// stdout alone never decides.
pub fn lines(sys: &dyn Sys, args: &[&str], needles: &[&str], what: &str) -> Result<String, String> {
    let cmd = Cmd::read(bin::JOURNALCTL, args).keeping(needles);
    let out = sys
        .run(&cmd)
        .map_err(|e| format!("cannot read {what}: {e}"))?;
    let no_match = out.status == 1 && out.stdout.trim().is_empty() && out.stderr.trim().is_empty();
    if !out.ok() && !no_match {
        return Err(format!(
            "cannot read {what}: journalctl exited {}",
            out.status
        ));
    }
    Ok(out.stdout)
}

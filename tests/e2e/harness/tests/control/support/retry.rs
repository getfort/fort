//! A call Fort answers `UNAVAILABLE` ("try again") while the gateway has not finished its
//! start-up checks (`provider_lint_pending`): it is repeated for a while, never ignored.

use std::process::Output;
use std::time::{Duration, Instant};

use crate::ctx::Ctx;
use crate::util::Res;

/// How long a "try again" answer is retried before its last answer is returned as it is.
const PATIENCE: Duration = Duration::from_secs(90);

/// Whether a failed call's stderr says the answer is only not ready yet.
pub fn is_try_again(stderr: &str) -> bool {
    stderr.contains("try again")
}

/// `fort <args>` with `stdin`, repeated every two seconds while Fort says "try again", for at
/// most [`PATIENCE`]; the last answer comes back whatever it was.
pub fn fort_stdin_patiently(ctx: &Ctx, args: &[&str], stdin: &[u8]) -> Res<Output> {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let out = ctx.fort_stdin(args, stdin)?;
        let again = !out.status.success() && is_try_again(&String::from_utf8_lossy(&out.stderr));
        if !again || Instant::now() >= deadline {
            return Ok(out);
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

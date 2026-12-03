//! The expired-token half of threat 24 (AUTH-002), last by name. `--ttl` below an hour is
//! refused (design/05 §2.4), too long to wait out, so the test issues a one-hour token and moves
//! the machine's clock forward 61 minutes (NTP off). The clock is never moved back: fortd refuses
//! to start when the clock is behind the ledger's newest entry by more than
//! `daemon.clock_skew_tolerance` (fail closed by design; VM run 8 left fortd down that way), and
//! NTP would step it back. So the machine stays at the forward time with NTP off, and the
//! [`Undo`] only makes sure fortd is up again, when the test fails too. Disposable machine only;
//! the production lifetime rule is untouched.

use std::process::{Command, Output};

use fort_e2e::cli::host_stdout;

use crate::steplog::step;
use crate::world::{Undo, systemctl, wait_fortd, world};

fn epoch() -> i64 {
    host_stdout("date", &["+%s"])
        .expect("date")
        .trim()
        .parse()
        .expect("epoch")
}

fn said(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// `token` with the first character of its secret changed: same prefix, wrong secret.
fn wrong_secret(token: &str) -> String {
    // `arc_pat_<10-char prefix>_<52-char secret>` (design/05 §2.4).
    let at = "arc_pat_".len() + 11;
    let mut t = token.to_owned();
    let other = if t.get(at..=at) == Some("a") {
        "b"
    } else {
        "a"
    };
    t.replace_range(at..=at, other);
    t
}

// contract: AUTH-002
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn auth_002_expired_token_refused() {
    let _step = step("auth_002_expired_token_refused");
    let w = world();
    let token = w.sa_token("expiring-sa", None);
    // `whoami` needs only a sign-in (the account holds no role; `status` needs `system:read`).
    let whoami = |t: &str| w.as_token(t, &["whoami"]);
    assert!(whoami(&token).status.success(), "a fresh token is accepted");

    let _undo = Undo(|| {
        systemctl(&["start", "fortd.service"]);
        wait_fortd();
    });
    let start = epoch();
    systemctl(&["stop", "fortd.service"]);
    let _ = Command::new("timedatectl")
        .args(["set-ntp", "false"])
        .status();
    let out = Command::new("date")
        .args(["-u", "-s", &format!("@{}", start + 61 * 60)])
        .status()
        .expect("date");
    assert!(out.success(), "cannot set the clock");
    // Restore hygiene (VM run 21): the gateway's sandbox tokens (gateway JWT TTL 3600 s) are past
    // their expiry on the new clock, so it restarts first and issues fresh ones; then fortd
    // starts and adopts its tool containers against it.
    systemctl(&["restart", "openshell-gateway.service"]);
    crate::model_ca::wait_gateway();
    systemctl(&["start", "fortd.service"]);
    wait_fortd();
    // Positive control after the jump: a token issued now is accepted, so the refusal below is
    // the old token's expiry, not a fortd that refuses every token on the new clock.
    let issued = w.ok(&["identity", "token", "issue", "expiring-sa", "--ttl", "1h"]);
    let fresh = crate::world::token_in(&issued);
    assert!(
        whoami(&fresh).status.success(),
        "a token issued after the clock jump is refused"
    );
    let refused = whoami(&token);
    assert_eq!(
        refused.status.code(),
        Some(3),
        "an expired token is not unauthenticated: {}",
        said(&refused)
    );
    // A local token's expiry is not told apart from any other token failure (AUTH-007, design/05
    // §2.4: every cause is `token_invalid`), and no ledger kind records it: the refusal must be
    // exactly a wrong secret's.
    let wrong = whoami(&wrong_secret(&token));
    assert_eq!(
        (wrong.status.code(), said(&wrong)),
        (Some(3), said(&refused)),
        "the expired token's refusal differs from a wrong secret's"
    );
}

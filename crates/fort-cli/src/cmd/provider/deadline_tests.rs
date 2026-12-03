//! SPA-625: `provider add` and `rotate` wait past the server's refresh wait; the other
//! provider calls keep `--timeout`.

#![allow(clippy::unwrap_used, reason = "tests: a failed parse should panic")]

use std::time::Duration;

use clap::Parser;
use fort_config::providers::ProvidersConfig;

use super::{PROVIDER_EXTRA, ProviderCmd, call_deadline};
use crate::args::DEFAULT_TIMEOUT;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: ProviderCmd,
}

fn cmd(args: &[&str]) -> ProviderCmd {
    let line = std::iter::once("provider").chain(args.iter().copied());
    Cli::try_parse_from(line).unwrap().cmd
}

#[test]
fn provider_add_and_rotate_extend_the_deadline() {
    // The CLI's default deadline outlasts the server's worst case at fort-config's defaults:
    // add waits the create, the refresh (register + refresh) and the compensating delete;
    // rotate waits register + rotation + refresh.
    let cfg = ProvidersConfig::default();
    let secs = |s: u32| Duration::from_secs(u64::from(s));
    let (register, refresh) = (
        secs(cfg.register_timeout_secs),
        secs(cfg.refresh_ready_timeout_secs),
    );
    let add = register + (register + refresh) + register;
    let rotate = register + secs(cfg.rotation_wait_secs) + refresh;
    let deadline = DEFAULT_TIMEOUT + PROVIDER_EXTRA;
    assert!(deadline > add, "{deadline:?} against add's {add:?}");
    assert!(
        deadline > rotate,
        "{deadline:?} against rotate's {rotate:?}"
    );
    for timeout in [Duration::from_secs(30), Duration::from_secs(10)] {
        for longer in [&["add", "openai"][..], &["rotate", "vtx"]] {
            let got = call_deadline(timeout, &cmd(longer));
            assert_eq!(got, timeout + PROVIDER_EXTRA, "{longer:?}");
        }
        for same in [&["list"][..], &["get", "vtx"], &["delete", "vtx", "--yes"]] {
            assert_eq!(call_deadline(timeout, &cmd(same)), timeout, "{same:?}");
        }
    }
}

/// The refresh wait from which `provider add` and `rotate` need a larger `--timeout`, as
/// design/08 §2.2, `PROVIDER_EXTRA`'s doc, the config field's doc and fortd's warning doc state it.
const DOCUMENTED_LIMIT_SECS: u64 = 120;

/// The documented limit is what the sums give: the default deadline minus the server's fixed
/// 90 s (three register waits), and design/08 states that number (Fable on #411: it once said
/// 150).
#[test]
fn refresh_wait_limit_matches_the_deadline() {
    let register = u64::from(ProvidersConfig::default().register_timeout_secs);
    let fixed = Duration::from_secs(3 * register);
    let limit = (DEFAULT_TIMEOUT + PROVIDER_EXTRA)
        .checked_sub(fixed)
        .unwrap();
    assert_eq!(Duration::from_secs(DOCUMENTED_LIMIT_SECS), limit);
    let read = |rel: &str| {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        std::fs::read_to_string(format!("{root}/{rel}")).unwrap()
    };
    let said =
        format!("`providers.refresh_ready_timeout_secs` of {DOCUMENTED_LIMIT_SECS} s or more");
    let design = read("docs/design/08-model-providers.md");
    assert!(design.contains(&said), "design/08 §2.2 states the limit");
    for rel in [
        "crates/fort-cli/src/cmd/provider.rs",
        "crates/fort-config/src/providers.rs",
        "bins/fortd/src/wiring/providers.rs",
    ] {
        let text = read(rel);
        assert!(
            text.contains(&format!("{DOCUMENTED_LIMIT_SECS} s")),
            "{rel}"
        );
        assert!(!text.contains("above 150"), "{rel}: the old limit");
    }
}

//! Ctrl-C while `fort apply` waits for the person's sign-in cancels the challenge (O1, API-013,
//! design/06 §2.11): the exit is 130 and the server was told to cancel. The test binary runs
//! itself as the "fort" process (`apply_step_up_child`) and the parent sends it a real SIGINT.

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fort_proto::v1::{ApplyBundleResponse, ChallengeState};
use support::control::StepUpScript;
use support::{Fake, config_dir, example};

const DIR: &str = "FORT_CTRLC_DIR";
const ARGS: &str = "FORT_CTRLC_ARGS";
const LIMIT: Duration = Duration::from_secs(30);

/// The "fort" process: does nothing unless the parent set the variables.
#[tokio::test]
async fn apply_step_up_child() {
    let (Ok(dir), Ok(args)) = (std::env::var(DIR), std::env::var(ARGS)) else {
        return;
    };
    let out: fort_cli::Sink = Arc::new(Mutex::new(std::io::stdout()));
    let err: fort_cli::Sink = Arc::new(Mutex::new(std::io::stderr()));
    let ctx = support::ctx(Path::new(&dir), "", None, out, err);
    let args = std::iter::once("fort").chain(args.split_whitespace());
    let code = fort_cli::run_args(args, &ctx).await;
    std::process::exit(i32::from(code));
}

fn spawn(dir: &Path, args: &str) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "apply_step_up_child",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(DIR, dir)
        .env(ARGS, args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn finish(child: &mut Child) -> i32 {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code().unwrap_or(-1);
        }
        if start.elapsed() > LIMIT {
            let _ = child.kill();
            panic!("the command did not end within {LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

// contract: API-013
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_apply_ctrl_c_cancels_the_challenge() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        c.apply = ApplyBundleResponse {
            apply_id: "ap1".into(),
            ..ApplyBundleResponse::default()
        };
        c.step_up = Some(StepUpScript {
            reason: "",
            states: vec![ChallengeState::Waiting],
            refuse_dry_run: false,
            invalid_reason: None,
        });
    });
    let a = example("a").display().to_string();
    let mut child = spawn(&cfg, &format!("apply {a} --yes"));
    // The person has not signed in: the CLI is polling.
    let start = Instant::now();
    while !fake.ctl(|c| !c.gets.is_empty()) {
        assert!(start.elapsed() < LIMIT, "the CLI never began polling");
        assert!(child.try_wait().unwrap().is_none(), "the command ended");
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid = rustix::process::Pid::from_child(&child);
    rustix::process::kill_process(pid, rustix::process::Signal::INT).unwrap();
    assert_eq!(finish(&mut child), 130);
    let (begun, cancelled) = fake.ctl(|c| (c.begins.len(), c.cancels.clone()));
    assert_eq!(begun, 1, "one challenge was begun");
    assert_eq!(cancelled.len(), 1, "and cancelled once: {cancelled:?}");
    assert_eq!(cancelled[0].challenge_id, "01JB8Z5Q3W4X6Y7Z8A9BCDEFCH");
    assert!(
        fake.ctl(|c| c.applies.iter().all(|r| r.step_up_challenge_id.is_empty())),
        "no apply carried a challenge"
    );
}

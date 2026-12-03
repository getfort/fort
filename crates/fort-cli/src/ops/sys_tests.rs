use std::time::{Duration, Instant};

use super::*;

fn cmd(program: &'static str, args: &[&str], deadline: Duration) -> Cmd {
    Cmd::new(program, args, deadline)
}

#[test]
fn host_sys_bounds() {
    // A hung child is killed and `run` returns within the deadline plus the cleanup bound.
    let deadline = Duration::from_millis(200);
    let start = Instant::now();
    let r = HostSys.run(&cmd("/bin/sleep", &["5"], deadline));
    let elapsed = start.elapsed();
    assert_eq!(
        r,
        Err(SysError::Timeout {
            program: "/bin/sleep",
            after: deadline
        })
    );
    assert!(
        elapsed < deadline + CLEANUP_BOUND + Duration::from_millis(300),
        "{elapsed:?}"
    );

    // More stdout than the limit is an error, never a prefix; the child is drained, not blocked.
    let start = Instant::now();
    let r = HostSys.run(&cmd(
        "/usr/bin/head",
        &["-c", "2000000", "/dev/zero"],
        Duration::from_secs(10),
    ));
    assert_eq!(
        r,
        Err(SysError::OutputTooLarge {
            program: "/usr/bin/head",
            limit: STDOUT_LIMIT
        })
    );
    assert!(start.elapsed() < Duration::from_secs(5));

    // A normal command, with its status and output.
    let ok = HostSys
        .run(&cmd("/bin/echo", &["hi"], READ_DEADLINE))
        .unwrap();
    assert_eq!((ok.status, ok.stdout.as_str()), (0, "hi\n"));
}

/// `seq 1 600000`: about 4 MiB of short lines, past `STDOUT_LIMIT`.
fn seq() -> Cmd {
    cmd("/usr/bin/seq", &["1", "600000"], Duration::from_secs(10))
}

#[test]
fn huge_output_is_read_through_a_line_filter() {
    // SPA-618: a check reads only the lines it needs, so a big output is no failure.
    assert!(matches!(
        HostSys.run(&seq()),
        Err(SysError::OutputTooLarge { .. })
    ));
    let kept = HostSys.run(&seq().keeping(&["99999"])).unwrap();
    let mut want = String::new();
    for n in (1..=600_000u32).filter(|n| n.to_string().contains("99999")) {
        want.push_str(&n.to_string());
        want.push('\n');
    }
    assert!(!want.is_empty());
    assert_eq!((kept.status, kept.stdout), (0, want));
    // Several needles keep a line that holds any of them, in order.
    let two = HostSys.run(&seq().keeping(&["600000", "599999"])).unwrap();
    assert_eq!(two.stdout, "599999\n600000\n");
}

#[test]
fn a_line_filter_never_hides_what_it_cannot_hold() {
    // The kept lines are still bounded, and a line longer than the limit is an error, not a
    // prefix: nothing passes or fails because the output was big.
    let too_many = HostSys.run(&seq().keeping(&["1"]));
    assert!(
        matches!(too_many, Err(SysError::OutputTooLarge { .. })),
        "{too_many:?}"
    );
    let one_line = cmd(
        "/usr/bin/head",
        &["-c", "2000000", "/dev/zero"],
        Duration::from_secs(10),
    )
    .keeping(&["x"]);
    let r = HostSys.run(&one_line);
    assert!(matches!(r, Err(SysError::OutputTooLarge { .. })), "{r:?}");
}

#[test]
fn a_line_filter_keeps_a_last_line_without_a_newline() {
    let c = cmd("/usr/bin/printf", &["a\\nkeep"], READ_DEADLINE).keeping(&["keep"]);
    assert_eq!(HostSys.run(&c).unwrap().stdout, "keep\n");
}

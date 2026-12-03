//! The host-command helpers: a command that failed is never read as one that found nothing.

use crate::util::{checked, stdout};

#[test]
fn a_failed_host_command_is_an_error_not_empty_output() {
    // contract: TLH-003 (a failed `docker cp` or `docker logs` must not read as "no secret" or
    // "no request"; the evidence helpers use `checked`)
    let err = checked("sh", &["-c", "echo partial; echo broken >&2; exit 3"]).unwrap_err();
    assert!(err.contains("broken"), "the stderr is in the error: {err}");
    assert_eq!(checked("true", &[]).unwrap().status.code(), Some(0));
    let ok = checked("sh", &["-c", "echo hello"]).unwrap();
    assert_eq!(String::from_utf8_lossy(&ok.stdout), "hello\n");
    // `stdout` keeps its contract: a failing exit is an error with its stderr.
    assert!(stdout("sh", &["-c", "echo no >&2; exit 1"]).is_err());
}

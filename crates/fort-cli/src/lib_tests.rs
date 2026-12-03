#![allow(clippy::unwrap_used)]

use fort_authn::client::ClientError;
use tonic::Code;

use super::*;

#[test]
fn exit_code_table() {
    // design/06 §2.11: 3 unauthenticated, 4 denied, 5 not found, 6 invalid/conflict,
    // 7 unavailable, 1 anything else.
    let want = [
        (Code::Ok, 1),
        (Code::Cancelled, 1),
        (Code::Unknown, 1),
        (Code::InvalidArgument, 6),
        (Code::DeadlineExceeded, 7),
        (Code::NotFound, 5),
        (Code::AlreadyExists, 6),
        (Code::PermissionDenied, 4),
        (Code::ResourceExhausted, 7),
        (Code::FailedPrecondition, 6),
        (Code::Aborted, 6),
        (Code::OutOfRange, 6),
        (Code::Unimplemented, 1),
        (Code::Internal, 1),
        (Code::Unavailable, 7),
        (Code::DataLoss, 1),
        (Code::Unauthenticated, 3),
    ];
    for (code, exit) in want {
        assert_eq!(exit_for(code), exit, "{code:?}");
        let e = CliError::Rpc {
            code,
            message: String::new(),
        };
        assert_eq!(e.exit_code(), exit, "{code:?}");
    }
    let client = |e: ClientError| CliError::from(e).exit_code();
    assert_eq!(
        client(ClientError::NotLoggedIn {
            context: "default".into()
        }),
        exit::UNAUTHENTICATED
    );
    assert_eq!(
        client(ClientError::ReloginRequired {
            context: "default".into()
        }),
        exit::UNAUTHENTICATED
    );
    assert_eq!(client(ClientError::BadFingerprint), exit::ERROR);
    assert_eq!(CliError::Usage(String::new()).exit_code(), exit::USAGE);
    assert_eq!(
        CliError::Connect(String::new()).exit_code(),
        exit::UNAVAILABLE
    );
    assert_eq!(CliError::Interrupted.exit_code(), exit::INTERRUPTED);
    assert_eq!(CliError::Internal("x").exit_code(), exit::ERROR);
}

#[test]
#[allow(clippy::panic)]
fn a_command_runs_on_its_own_thread() {
    // SPA-671: never on the calling (main) thread, whose stack musl does not report.
    let caller = std::thread::current().id();
    let (id, name) = on_own_thread(|| {
        let me = std::thread::current();
        (me.id(), me.name().map(str::to_owned))
    })
    .unwrap();
    assert_ne!(id, caller);
    assert_eq!(name.as_deref(), Some("fort"));
    assert_eq!(on_own_thread(|| -> u8 { panic!("boom") }), None);
}

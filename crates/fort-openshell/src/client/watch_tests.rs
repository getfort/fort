//! The watch's resume cursor (D17): the byte-wise greatest seen, reset only on a restart.

use tonic::{Code, Status};

use super::watch::{advance, restart};

#[test]
fn watch_cursor_keeps_maximum() {
    let at = |n: u32| format!("s:{n:020}");
    let mut cursor = String::new();
    advance(&mut cursor, &at(5));
    advance(&mut cursor, &at(3));
    assert_eq!(cursor, at(5), "a smaller, later cursor never moves it back");
    advance(&mut cursor, "");
    advance(&mut cursor, &at(7));
    assert_eq!(cursor, at(7));

    let mut c = at(9);
    advance(&mut c, &at(10));
    assert_eq!(c, at(10), "equal widths: byte order");
    let mut c = "a9".to_owned();
    advance(&mut c, "b");
    assert_eq!(c, "b", "byte order, not length");

    let mut c = at(7);
    assert!(!restart(&Status::new(Code::Unavailable, ""), &mut c));
    assert_eq!(c, at(7), "kept across an ordinary reconnect");
    assert!(restart(&Status::new(Code::OutOfRange, ""), &mut c));
    assert_eq!(c, "", "reset after OUT_OF_RANGE");
    assert!(
        !restart(&Status::new(Code::OutOfRange, ""), &mut c),
        "no cursor: nothing to drop, so the watch ends instead"
    );
    let mut c = at(7);
    assert!(restart(&Status::new(Code::InvalidArgument, ""), &mut c));
    assert_eq!(c, "");
}

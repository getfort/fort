use proptest::prelude::*;

use super::normalize;

fn norm(raw: &[u8]) -> String {
    normalize(raw).unwrap()
}

#[test]
fn pol_001_line_endings_bom_and_final_newline() {
    // contract: POL-001
    assert_eq!(norm(b"a: 1\r\nb: 2\r\n"), "a: 1\nb: 2\n");
    assert_eq!(norm(b"a: 1\rb: 2"), "a: 1\nb: 2\n");
    assert_eq!(norm(b"a\r\r\nb"), "a\n\nb\n");
    assert_eq!(norm("\u{feff}a: 1\n".as_bytes()), "a: 1\n");
    assert_eq!(norm("a\u{feff}\n".as_bytes()), "a\u{feff}\n");
    assert_eq!(norm(b""), "");
    assert_eq!(norm("\u{feff}".as_bytes()), "");
    assert_eq!(norm(b"x  \t# kept \n"), "x  \t# kept \n");
}

#[test]
fn pol_001_invalid_utf8_is_refused() {
    // contract: POL-001 (E0105)
    assert!(normalize(b"a: \xff\n").is_none());
    assert!(normalize(b"\xef\xbb").is_none());
    // A second leading BOM would be stripped again from canonical content (not idempotent).
    assert!(normalize("\u{feff}\u{feff}a\n".as_bytes()).is_none());
}

proptest! {
    #[test]
    fn pol_001_normalize_is_idempotent(s in any::<String>()) {
        // contract: POL-001
        let Some(once) = normalize(s.as_bytes()) else {
            let two_boms = s.starts_with("\u{feff}\u{feff}");
            prop_assert!(two_boms);
            return Ok(());
        };
        prop_assert_eq!(norm(once.as_bytes()), once.clone());
        prop_assert!(!once.contains('\r'));
        prop_assert!(once.is_empty() || once.ends_with('\n'));
    }

    #[test]
    fn pol_001_crlf_and_lf_sources_normalise_alike(lines in prop::collection::vec("[^\r\n\u{feff}]{0,20}", 0..8)) {
        // contract: POL-001
        let lf = lines.join("\n");
        let crlf = format!("\u{feff}{}", lines.join("\r\n"));
        prop_assert_eq!(norm(lf.as_bytes()), norm(crlf.as_bytes()));
    }
}

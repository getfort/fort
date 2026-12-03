use std::time::Duration;

use fort_testkit::supervisor::{TempDir, TokenMinter};

use super::*;

fn key(dir: &TempDir, kid: &str) -> Key {
    let (pem, kid_path) = TokenMinter::new(kid)
        .unwrap()
        .write_files(dir.path())
        .unwrap();
    load(&pem, &kid_path).unwrap()
}

const T0: TimestampMs = TimestampMs::from_millis(1_793_404_800_000);

fn at(secs: i64) -> TimestampMs {
    TimestampMs::from_millis(T0.as_millis() + secs * 1000)
}

#[test]
fn keys_rotation_keeps_the_previous_key_for_the_overlap() {
    let dir = TempDir::new().unwrap();
    let k1 = key(&dir, "k1");
    let keys = Keys::new(k1);
    let k2 = key(&dir, "k2");
    keys.reload(k2, T0, Duration::from_hours(1));
    let set = keys.get();
    assert!(set.find("k2", at(0)).is_some());
    assert!(set.find("k1", at(3599)).is_some());
    assert!(set.find("k1", at(3600)).is_none());
}

#[test]
fn keys_unchanged_reload_keeps_overlap() {
    // Codex gate 2: a second reload of the same files must not replace `previous` (K1) with K2.
    let dir = TempDir::new().unwrap();
    let keys = Keys::new(key(&dir, "k1"));
    let k2 = key(&dir, "k2");
    keys.reload(k2.clone(), T0, Duration::from_hours(1));
    keys.reload(k2, at(1800), Duration::from_hours(1));
    let set = keys.get();
    assert!(
        set.find("k1", at(3599)).is_some(),
        "the original overlap holds"
    );
    assert!(set.find("k1", at(3600)).is_none(), "and is not extended");
    assert!(set.find("k2", at(3600)).is_some());
}

#[test]
fn keys_files_must_be_usable() {
    let dir = TempDir::new().unwrap();
    let (pem, kid) = TokenMinter::new("k1")
        .unwrap()
        .write_files(dir.path())
        .unwrap();
    std::fs::write(&kid, "").unwrap();
    assert!(matches!(load(&pem, &kid), Err(KeyError::Invalid(_))));
    std::fs::write(&kid, "k1\n").unwrap();
    std::fs::write(&pem, "not a key").unwrap();
    assert!(matches!(load(&pem, &kid), Err(KeyError::Invalid(_))));
    assert!(matches!(
        load(&dir.path().join("absent"), &kid),
        Err(KeyError::Read { .. })
    ));
}

/// A `public.pem` holding the bytes `der` as a `PUBLIC KEY` block.
fn pem_of(der: &[u8]) -> String {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n")
}

/// An SPKI with the Ed25519 header, `oid` last byte as given, and a bit string of `n` key bytes.
fn spki(oid_last: u8, n: usize) -> Vec<u8> {
    let mut der = vec![
        0x30,
        // The algorithm sequence (7 bytes) and the bit string (3 header bytes and `n` key bytes).
        u8::try_from(7 + 3 + n).unwrap(),
        0x30,
        0x05,
        0x06,
        0x03,
        0x2b,
        0x65,
        oid_last,
    ];
    der.extend([0x03, u8::try_from(n + 1).unwrap(), 0x00]);
    der.extend(vec![7u8; n]);
    der
}

fn write_key(dir: &TempDir, pem: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let path = dir.path().join("public.pem");
    let kid = dir.path().join("kid");
    std::fs::write(&path, pem).unwrap();
    std::fs::write(&kid, "k1\n").unwrap();
    (path, kid)
}

// contract: ENF-014 (a key file the cross-check cannot compare is refused at load)
#[test]
fn keys_spki_with_wrong_size_bit_string_is_invalid() {
    let dir = TempDir::new().unwrap();
    for n in [31, 33] {
        let text = pem_of(&spki(0x70, n));
        // The fixture is a well-formed SPKI the existing PEM decoder takes: only the key-size rule
        // refuses it.
        assert!(
            jsonwebtoken::DecodingKey::from_ed_pem(text.as_bytes()).is_ok(),
            "{n} bytes: a well-formed SPKI"
        );
        let (pem, kid) = write_key(&dir, &text);
        let Err(KeyError::Invalid(file)) = load(&pem, &kid) else {
            panic!("a {n}-byte bit string loaded");
        };
        assert!(file.ends_with("public.pem"), "{file}");
    }
}

#[test]
fn keys_spki_of_another_algorithm_is_invalid() {
    let dir = TempDir::new().unwrap();
    // The existing PEM decoder refuses this one too (its algorithm is X25519); the SPKI check is
    // defence in depth, and the wrong-size test above is the one only that check can fail.
    let text = pem_of(&spki(0x6e, 32));
    let (pem, kid) = write_key(&dir, &text);
    assert!(matches!(load(&pem, &kid), Err(KeyError::Invalid(_))));
}

#[test]
fn keys_exact_ed25519_spki_loads_with_its_raw_key() {
    let dir = TempDir::new().unwrap();
    let k = key(&dir, "k1");
    assert_eq!(k.kid, "k1");
    assert_ne!(k.x, [0; 32], "the raw key was read from the PEM");
}

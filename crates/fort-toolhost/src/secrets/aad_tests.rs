// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fort_core::ProjectId;
use fort_core::toolhost::{SecretKind, SecretName};

use super::{aad, from_blob, to_blob};
use crate::secrets::{FileKek, Kek, RevealKey, Sealed, SecretError};

fn project(n: u64) -> ProjectId {
    ProjectId::from_ulid(ulid::Ulid::from_parts(1, n.into()))
}

fn name(s: &str) -> SecretName {
    SecretName::new(s).unwrap()
}

fn refused(kek: &FileKek, aad: &[u8], sealed: &Sealed) -> bool {
    matches!(
        kek.open(&RevealKey::new(), aad, sealed),
        Err(SecretError::Decrypt)
    )
}

#[test]
fn tool_secret_aad_binding() {
    // contract: TLH-005 (design/15 §7 `tool_secret_aad_binding`: a ciphertext moved to another
    // project, name, version or kind, opened under another KEK, or altered, fails with `Decrypt`)
    let (kek, other_kek) = (FileKek::from_bytes(&[7; 32]), FileKek::from_bytes(&[8; 32]));
    let (p, n) = (project(1), name("db-password"));
    let right = aad(&p, &n, 2, SecretKind::Opaque);
    let sealed = kek.seal(&right, b"hunter2").unwrap();
    assert_eq!(
        kek.open(&RevealKey::new(), &right, &sealed)
            .unwrap()
            .as_slice(),
        b"hunter2"
    );
    for other in [
        aad(&project(2), &n, 2, SecretKind::Opaque),
        aad(&p, &name("db-password2"), 2, SecretKind::Opaque),
        aad(&p, &n, 1, SecretKind::Opaque),
        aad(&p, &n, 3, SecretKind::Opaque),
        aad(&p, &n, 2, SecretKind::Registry),
    ] {
        assert!(refused(&kek, &other, &sealed));
    }
    assert!(refused(&other_kek, &right, &sealed));
    let relabelled = Sealed {
        kek_id: other_kek.id(),
        ..sealed.clone()
    };
    assert!(refused(&other_kek, &right, &relabelled));
    let mut altered = Vec::new();
    for i in [0, sealed.ciphertext.len() - 1] {
        let mut flipped = sealed.clone();
        flipped.ciphertext[i] ^= 1;
        altered.push(flipped);
    }
    let mut nonce = sealed.clone();
    nonce.nonce[0] ^= 1;
    altered.push(nonce);
    assert!(altered.iter().all(|a| refused(&kek, &right, a)));
    let blob = to_blob(sealed.clone());
    assert_eq!(from_blob(&blob).unwrap(), sealed);
    let short = fort_store::types::SealedBlob {
        nonce: vec![0; 11],
        ..blob
    };
    assert!(matches!(from_blob(&short), Err(SecretError::Decrypt)));
}

#[test]
fn aad_is_the_documented_layout() {
    // contract: TLH-005 (design/15 §2.2: context ‖ 0 ‖ project ‖ 0 ‖ name ‖ 0 ‖ u32_be ‖ 0 ‖ kind)
    let p = project(1);
    let mut want = b"fort/toolsecret/v1\0".to_vec();
    want.extend_from_slice(p.to_string().as_bytes());
    want.extend_from_slice(b"\0kube-token\0\0\0\x01\x02\0registry");
    assert_eq!(
        aad(&p, &name("kube-token"), 258, SecretKind::Registry),
        want
    );
}

#[test]
fn seal_uses_a_fresh_nonce_and_the_kek_id() {
    let kek = FileKek::from_bytes(&[7; 32]);
    let a = kek.seal(b"aad", b"same").unwrap();
    let b = kek.seal(b"aad", b"same").unwrap();
    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.ciphertext, b.ciphertext);
    assert_eq!(a.ciphertext.len(), 4 + 16);
    // The first 8 bytes of sha256 of 32 bytes of 7, as hex.
    assert_eq!(kek.id().0.len(), 16);
    assert_eq!(a.kek_id, kek.id());
    assert_ne!(kek.id(), FileKek::from_bytes(&[8; 32]).id());
}

#[test]
fn file_kek_needs_exactly_32_bytes() {
    let dir = std::env::temp_dir().join(format!("fort-kek-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("toolsecrets.kek");
    std::fs::write(&path, [7; 32]).unwrap();
    let loaded = FileKek::load(&path).unwrap();
    assert_eq!(loaded.id(), FileKek::from_bytes(&[7; 32]).id());
    for bad in [&[7; 31][..], &[7; 33][..], &[][..]] {
        std::fs::write(&path, bad).unwrap();
        assert!(matches!(
            FileKek::load(&path),
            Err(SecretError::KekUnavailable)
        ));
    }
    let missing = dir.join("missing.kek");
    assert!(matches!(
        FileKek::load(&missing),
        Err(SecretError::KekUnavailable)
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

/// SPA-338: a symlink where `toolsecrets.kek.next` would be is a staged rotation too, dangling or
/// not (`rotate` refuses the same file); only an absent entry lets the load through.
#[test]
fn file_kek_refuses_a_symlink_where_kek_next_would_be() {
    let dir = std::env::temp_dir().join(format!("fort-kek-link-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("toolsecrets.kek");
    std::fs::write(&path, [7; 32]).unwrap();
    assert!(FileKek::load(&path).is_ok());
    let next = dir.join("toolsecrets.kek.next");
    std::os::unix::fs::symlink(dir.join("nowhere"), &next).unwrap();
    assert!(matches!(
        FileKek::load(&path),
        Err(SecretError::KekUnavailable)
    ));
    std::fs::remove_file(&next).unwrap();
    std::fs::write(dir.join("other"), [8; 32]).unwrap();
    std::os::unix::fs::symlink(dir.join("other"), &next).unwrap();
    assert!(matches!(
        FileKek::load(&path),
        Err(SecretError::KekUnavailable)
    ));
    std::fs::remove_file(&next).unwrap();
    assert!(FileKek::load(&path).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

/// D3 (PR #113): a staged `toolsecrets.kek.next` is a barrier that survives a reboot. While it
/// sits beside the key file, nothing may load the old KEK.
#[test]
fn file_kek_refuses_while_rotation_is_staged() {
    let dir = std::env::temp_dir().join(format!("fort-kek-next-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("toolsecrets.kek");
    std::fs::write(&path, [7; 32]).unwrap();
    assert!(FileKek::load(&path).is_ok());
    let next = dir.join("toolsecrets.kek.next");
    std::fs::write(&next, [8; 32]).unwrap();
    assert!(matches!(
        FileKek::load(&path),
        Err(SecretError::KekUnavailable)
    ));
    std::fs::remove_file(&next).unwrap();
    assert!(FileKek::load(&path).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fort_core::toolhost::{SecretKind, SecretMeta, SecretName, ToolServerId};
use fort_core::{ActorRef, ProjectId, TimestampMs};
use fort_store::types::{SecretOwner, StoredSecret};

use super::{ResealError, reseal_stored};
use crate::secrets::aad::{aad, from_blob, to_blob};
use crate::secrets::{FileKek, Kek, KekRotation, RevealKey};
use crate::token::RelayToken;

fn old() -> FileKek {
    FileKek::from_bytes(&[1; 32])
}

fn new() -> FileKek {
    FileKek::from_bytes(&[2; 32])
}

/// The rotation from `old()` to `new()`; this crate's tests may build one from its parts.
fn rotation() -> KekRotation {
    KekRotation {
        old: old(),
        new: new(),
    }
}

fn meta() -> SecretMeta {
    let by = ActorRef::system();
    SecretMeta {
        project: ProjectId::from_ulid(ulid::Ulid::from_parts(1, 7)),
        name: SecretName::new("github-token").unwrap(),
        kind: SecretKind::Opaque,
        version: 3,
        created_by: by.clone(),
        updated_by: by,
        created_at: TimestampMs(0),
        updated_at: TimestampMs(0),
    }
}

/// A tool secret sealed under `kek` the way `SealedSecrets::put` seals it.
fn stored_secret(kek: &FileKek, value: &[u8]) -> StoredSecret {
    let m = meta();
    let sealed = kek
        .seal(&aad(&m.project, &m.name, m.version, m.kind), value)
        .unwrap();
    StoredSecret {
        owner: SecretOwner::Secret(m),
        sealed: to_blob(sealed),
    }
}

#[test]
fn reseal_stored_roundtrip() {
    // A tool secret: opens under the new key with its own AAD, same owner and value.
    let s = stored_secret(&old(), b"s3cret");
    let blob = reseal_stored(&rotation(), &s).unwrap();
    assert_eq!(blob.kek_id, new().id().0);
    assert_ne!(blob.ciphertext, s.sealed.ciphertext);
    let m = meta();
    let own = aad(&m.project, &m.name, m.version, m.kind);
    let plain = new()
        .open(&RevealKey::new(), &own, &from_blob(&blob).unwrap())
        .unwrap();
    assert_eq!(plain.as_slice(), b"s3cret");
    // The AAD is unchanged: another version's AAD does not open it, and the old key no longer does.
    let other = aad(&m.project, &m.name, m.version + 1, m.kind);
    assert!(
        new()
            .open(&RevealKey::new(), &other, &from_blob(&blob).unwrap())
            .is_err()
    );
    assert!(
        old()
            .open(&RevealKey::new(), &own, &from_blob(&blob).unwrap())
            .is_err()
    );

    // A relay token: `RelayToken::open` reads it back under the new key.
    let id = ToolServerId::from_ulid(ulid::Ulid::from_parts(2, 9));
    let token = RelayToken::generate(5).unwrap();
    let row = StoredSecret {
        owner: SecretOwner::RelayToken(id),
        sealed: token.seal(&old(), &id).unwrap(),
    };
    let blob = reseal_stored(&rotation(), &row).unwrap();
    let back = RelayToken::open(&new(), &id, &blob).unwrap();
    assert_eq!(back.rev(), 5);
    assert_eq!(*back.encoded(), *token.encoded());
}

#[test]
fn reseal_stored_wrong_old_key_fails() {
    // Sealed under a third key that claims the old key's id: the tag check refuses it.
    let third = FileKek::from_bytes(&[3; 32]);
    let mut s = stored_secret(&third, b"v");
    s.sealed.kek_id = old().id().0;
    assert_eq!(reseal_stored(&rotation(), &s), Err(ResealError::Open));

    // A row under another key id is refused before any decryption.
    let s = stored_secret(&new(), b"v");
    assert_eq!(reseal_stored(&rotation(), &s), Err(ResealError::OtherKek));

    // The store's error is what `reseal_all` callbacks return.
    let e: fort_store::types::ResealError = ResealError::Open.into();
    assert_eq!(e, fort_store::types::ResealError);
}

#[test]
fn kek_rotation_load_refuses_bad_files() {
    // contract: TLH-014 (a rotation reads both keys from their files, beside each other: each a
    // regular file of exactly 32 bytes, so a caller cannot slip in a key by symlink or short read)
    let dir = std::env::temp_dir().join(format!("fort-kek-rotation-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (current, staged) = (
        dir.join("toolsecrets.kek"),
        dir.join("toolsecrets.kek.next"),
    );
    std::fs::write(&current, [1; 32]).unwrap();
    assert!(KekRotation::load(&current).is_err(), "no staged key");
    let elsewhere = dir.join("elsewhere");
    std::fs::write(&elsewhere, [2; 32]).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &staged).unwrap();
    assert!(KekRotation::load(&current).is_err(), "a staged symlink");
    std::fs::remove_file(&staged).unwrap();
    std::fs::write(&staged, [2; 31]).unwrap();
    assert!(KekRotation::load(&current).is_err(), "a short staged key");
    std::fs::write(&staged, [2; 32]).unwrap();
    let r = KekRotation::load(&current).unwrap();
    assert_eq!((r.old_id(), r.new_id()), (old().id(), new().id()));
    std::fs::remove_dir_all(&dir).unwrap();
}

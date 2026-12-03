//! The key registry (SEC-010, design/12 §6).

use fort_config::keys::{
    self, KeyFile, KeyKind, KeyPurpose, Owner, REGISTRY, RegistryError, check_registry,
    check_unique,
};

// contract: SEC-010
#[test]
fn sec_010_key_purpose_registry() {
    assert_eq!(check_unique(), Ok(()));
    for purpose in KeyPurpose::ALL {
        let files: Vec<&KeyFile> = REGISTRY
            .iter()
            .filter(|f| f.purpose == Some(purpose))
            .collect();
        assert_eq!(files.len(), 1, "{purpose:?} must have exactly one file");
        assert_eq!(files[0].path, purpose.path());
        assert_eq!(KeyPurpose::of_path(purpose.path()), Some(purpose));
    }
    // Every purpose-bearing file is a Fort secret, 0600.
    for f in REGISTRY.iter().filter(|f| f.purpose.is_some()) {
        assert_eq!((f.owner, f.mode), (Owner::Fort, 0o600), "{}", f.path);
    }
    // Public material and gateway-only keys have no purpose.
    for path in [keys::LEDGER_PUB, keys::CA_CERT, keys::GATEWAY_JWT_SIGNING] {
        assert_eq!(KeyPurpose::of_path(path), None);
    }
    // The reserved A2A key is listed but never created.
    let a2a = REGISTRY.iter().find(|f| f.path == keys::A2A_KEY).unwrap();
    assert!(!a2a.created);

    let mut dup_path = REGISTRY.to_vec();
    dup_path.push(KeyFile {
        purpose: None,
        ..REGISTRY[0]
    });
    assert_eq!(
        check_registry(&dup_path),
        Err(RegistryError::DuplicatePath(REGISTRY[0].path))
    );

    let mut dup_purpose = REGISTRY.to_vec();
    dup_purpose.push(KeyFile {
        path: "/var/lib/fort/keys/attest2.key",
        owner: Owner::Fort,
        mode: 0o600,
        kind: KeyKind::Secret32,
        purpose: Some(KeyPurpose::Attestation),
        created: true,
    });
    assert_eq!(
        check_registry(&dup_purpose),
        Err(RegistryError::DuplicatePurpose(KeyPurpose::Attestation))
    );

    let missing: Vec<KeyFile> = REGISTRY
        .iter()
        .copied()
        .filter(|f| f.purpose != Some(KeyPurpose::OtlpAuth))
        .collect();
    assert_eq!(
        check_registry(&missing),
        Err(RegistryError::MissingPurpose(KeyPurpose::OtlpAuth))
    );
}

/// The local-password pepper is its own key file, never the token pepper (design/18 §2).
#[test]
fn sec_010_local_pepper_separate() {
    // contract: SEC-010
    let local = KeyPurpose::LocalPasswordHashing;
    assert_eq!(local.path(), keys::LOCAL_PASSWORD_PEPPER);
    assert_ne!(keys::LOCAL_PASSWORD_PEPPER, keys::TOKEN_PEPPER);
    let file = REGISTRY.iter().find(|f| f.purpose == Some(local)).unwrap();
    assert_eq!(file.kind, KeyKind::Secret32);
    assert_eq!((file.owner, file.mode), (Owner::Fort, 0o600));
    assert!(file.created, "`fort up` creates it; fortd never does");
    assert_eq!(
        KeyPurpose::of_path(keys::TOKEN_PEPPER),
        Some(KeyPurpose::TokenHashing)
    );
}

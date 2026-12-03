use fort_core::toolhost::ToolServerId;
use fort_store::types::SealedBlob;

use super::RelayToken;
use crate::host::ToolHostError;
use crate::secrets::{FileKek, Kek};

fn kek() -> FileKek {
    FileKek::from_bytes(&[9; 32])
}

fn id(n: u64) -> ToolServerId {
    ToolServerId::from_ulid(ulid::Ulid::from_parts(n, 1))
}

fn opened(blob: &SealedBlob, of: u64) -> Result<RelayToken, ToolHostError> {
    RelayToken::open(&kek(), &id(of), blob)
}

#[test]
fn token_round_trips() {
    let t = RelayToken::generate(7).unwrap();
    let blob = t.seal(&kek(), &id(1)).unwrap();
    let back = opened(&blob, 1).unwrap();
    assert_eq!(back.rev(), 7);
    assert_eq!(*back.encoded(), *t.encoded());
}

#[test]
fn token_other_id_fails() {
    let blob = RelayToken::generate(1)
        .unwrap()
        .seal(&kek(), &id(1))
        .unwrap();
    assert!(matches!(opened(&blob, 2), Err(ToolHostError::SecretStore)));
}

#[test]
fn token_short_plaintext_fails() {
    // A well-sealed value under the token's AAD whose plaintext is not 4 + 32 bytes.
    let t = RelayToken::generate(1)
        .unwrap()
        .seal(&kek(), &id(1))
        .unwrap();
    let k = kek();
    let aad = [
        b"fort/relaytoken/v1".as_slice(),
        b"\0",
        id(1).to_string().as_bytes(),
    ]
    .concat();
    for len in [0, 4, 35, 37] {
        let s = k.seal(&aad, &vec![1; len]).unwrap();
        let blob = SealedBlob {
            nonce: s.nonce.to_vec(),
            ciphertext: s.ciphertext,
            kek_id: t.kek_id.clone(),
        };
        assert!(
            matches!(opened(&blob, 1), Err(ToolHostError::SecretStore)),
            "{len}"
        );
    }
}

#[test]
fn token_bad_nonce_fails() {
    let mut blob = RelayToken::generate(1)
        .unwrap()
        .seal(&kek(), &id(1))
        .unwrap();
    blob.nonce.pop();
    assert!(matches!(opened(&blob, 1), Err(ToolHostError::SecretStore)));
    let mut blob = RelayToken::generate(1)
        .unwrap()
        .seal(&kek(), &id(1))
        .unwrap();
    blob.ciphertext[0] ^= 1;
    assert!(matches!(opened(&blob, 1), Err(ToolHostError::SecretStore)));
}

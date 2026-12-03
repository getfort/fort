// The loader's mode checks are Unix-only (Fort runs on Linux).
#![cfg(unix)]

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use ed25519_dalek::Signer;

use super::{KeyError, LedgerKey, parse_public_key};

// RFC 8032 §7.1, test 1.
const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const SIG_EMPTY: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
const KEY_ID: &str = "ed25519:21fe31dfa154a261626bf854046fd227";

fn seed() -> [u8; 32] {
    super::unhex::<32>(SEED).unwrap()
}

/// A fresh 0700 directory of its own, removed on drop.
struct KeyDir(PathBuf);

impl KeyDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fort-ledger-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }

    /// Writes `bytes` to `name` with `mode`.
    fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        path
    }
}

impl Drop for KeyDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn load(path: &Path) -> Result<String, KeyError> {
    LedgerKey::load(path).map(|k| k.key_id().as_str().to_owned())
}

#[test]
fn keys_rfc8032_test1() {
    let key = LedgerKey::from_seed(&seed()).unwrap();
    assert_eq!(key.public_key_file_text(), format!("{PUBLIC}\n"));
    assert_eq!(super::hex(&key.signing.sign(b"").to_bytes()), SIG_EMPTY);
    assert_eq!(key.key_id().as_str(), KEY_ID);
    let public = parse_public_key(&key.public_key_file_text()).unwrap();
    assert_eq!(public, key.verifying_key());
    assert_eq!(parse_public_key(PUBLIC).unwrap(), key.verifying_key());
    let upper = parse_public_key(&PUBLIC.to_uppercase());
    assert_eq!(upper, Err(KeyError::PublicKeyFormat));
    // The identity point is a valid encoding but a weak key.
    let identity = format!("01{}", "00".repeat(31));
    assert_eq!(parse_public_key(&identity), Err(KeyError::PublicKeyInvalid));
    assert!(!format!("{key:?}").contains(SEED));
}

#[test]
fn keys_load_private_seed() {
    // SEC-001, loader side: only a 0600 (or 0400) file in a 0700 directory is accepted.
    let dir = KeyDir::new("modes");
    for mode in [0o600, 0o400] {
        let ok = dir.file(&format!("ok-{mode:o}"), &seed(), mode);
        assert_eq!(load(&ok).unwrap(), KEY_ID);
    }
    for mode in [0o640, 0o604, 0o666, 0o700, 0o4600, 0o1600] {
        let path = dir.file(&format!("bad-{mode:o}"), &seed(), mode);
        assert_eq!(load(&path), Err(KeyError::Permissions(mode)));
    }
    let ok = dir.file("ledger.ed25519", &seed(), 0o600);
    fs::set_permissions(&dir.0, Permissions::from_mode(0o750)).unwrap();
    assert_eq!(load(&ok), Err(KeyError::DirectoryPermissions(0o750)));
    fs::set_permissions(&dir.0, Permissions::from_mode(0o701)).unwrap();
    assert_eq!(load(&ok), Err(KeyError::DirectoryPermissions(0o701)));
}

#[test]
fn keys_refuse_bad_files() {
    let dir = KeyDir::new("files");
    for (name, len) in [("short", 31), ("long", 33), ("empty", 0)] {
        let path = dir.file(name, &vec![7; len], 0o600);
        assert_eq!(load(&path), Err(KeyError::Length));
    }
    // Never follows a symlink, even to a good key.
    let target = dir.file("target", &seed(), 0o600);
    let link = dir.0.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(load(&link), Err(KeyError::NotAFile));
    assert_eq!(load(&dir.0), Err(KeyError::NotAFile));
    // Devices (and FIFOs) are refused before they are opened.
    assert_eq!(load(Path::new("/dev/null")), Err(KeyError::NotAFile));
    let missing = dir.0.join("missing");
    assert_eq!(
        load(&missing),
        Err(KeyError::Io(std::io::ErrorKind::NotFound))
    );
}

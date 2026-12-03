use std::os::unix::fs::PermissionsExt as _;

use super::*;

/// design/03 §7.1.
const KEY_HEX: &str = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
const VALUE: &str = "v1.eyJhIjoiMDFKQkIzWDdLMk05UTRSOFM2VDBWMVcyWTMiLCJkIjoiYXBwcm92ZSIsImUiOjE3OTI2NTY5MDAwMDAsImgiOiIxNmM4MTViMTIwOWVhMTAwIiwibiI6InE5WmszdlQxYlgweVIycEwiLCJzIjoib25jZSIsInYiOjF9.Dm1e_eRHWaM-YfKpowB7r4SaYd9u5V2K-acefVmbj5s";
const BEFORE: i64 = 1_792_656_000_000;

fn key() -> ActionKey {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&KEY_HEX[i * 2..i * 2 + 2], 16).unwrap();
    }
    ActionKey::from_bytes(k)
}

fn claims() -> SlackActionClaims {
    SlackActionClaims {
        version: 1,
        approval_id: "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap(),
        action: SlackAction::Approve,
        scope: GrantScope::Once,
        grant_hash_prefix: "16c815b1209ea100".into(),
        expires_at_ms: 1_792_656_900_000,
        nonce: "q9Zk3vT1bX0yR2pL".into(),
    }
}

/// A value whose claims segment is `json`, MAC'd correctly under `key()`.
fn signed(json: &str) -> String {
    let segment = URL_SAFE_NO_PAD.encode(json);
    let tag = URL_SAFE_NO_PAD.encode(key().sign(&segment).unwrap().finalize().into_bytes());
    format!("v1.{segment}.{tag}")
}

#[test]
fn apr_013_slack_action_vector() {
    // contract: APR-013
    assert_eq!(mint(&key(), &claims()).unwrap(), VALUE);
    assert_eq!(verify_value(VALUE, &key(), BEFORE).unwrap(), claims());

    // `d` changed without re-MAC.
    let deny = jcs(&SlackActionClaims {
        action: SlackAction::Deny,
        ..claims()
    });
    let tag = VALUE.rsplit('.').next().unwrap();
    let forged = format!("v1.{}.{tag}", URL_SAFE_NO_PAD.encode(deny));
    assert_eq!(verify_value(&forged, &key(), BEFORE), Err(MacError::BadMac));
    // `e` in the past.
    assert_eq!(
        verify_value(VALUE, &key(), 1_792_656_900_000),
        Err(MacError::Expired)
    );
    // One MAC byte flipped, another key, and a truncated value.
    let mut bytes = VALUE.as_bytes().to_vec();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'Y' { b'Z' } else { b'Y' };
    let flipped = String::from_utf8(bytes).unwrap();
    assert!(verify_value(&flipped, &key(), BEFORE).is_err());
    let other = ActionKey::from_bytes([9u8; 32]);
    assert_eq!(verify_value(VALUE, &other, BEFORE), Err(MacError::BadMac));
    for v in ["", "v1", "v2.a.b", "v1.a.b.c", &VALUE[..VALUE.len() - 4]] {
        assert!(verify_value(v, &key(), BEFORE).is_err(), "{v}");
    }
    // Correctly MAC'd but not the canonical seven: extra key, reordered, a bad scope or nonce.
    let canonical = jcs(&claims());
    for bad in [
        canonical.replace("\"v\":1}", "\"v\":1,\"x\":1}"),
        canonical.replace("{\"a\"", "{ \"a\""),
        canonical.replace("\"s\":\"once\"", "\"s\":\"always\""),
        canonical.replace("q9Zk3vT1bX0yR2pL", "q9Zk3vT1bX0yR2p!"),
        canonical.replace("\"v\":1", "\"v\":2"),
        canonical.replace("16c815b1209ea100", "16C815B1209EA100"),
    ] {
        assert_eq!(
            verify_value(&signed(&bad), &key(), BEFORE),
            Err(MacError::Malformed),
            "{bad}"
        );
    }
    // The card swap and the scope mismatch are the press handler's checks (`actions`); the
    // claims they compare come back exactly as minted.
    let run = SlackActionClaims {
        scope: GrantScope::Run,
        ..claims()
    };
    let value = mint(&key(), &run).unwrap();
    assert_eq!(
        verify_value(&value, &key(), BEFORE).unwrap().scope,
        GrantScope::Run
    );
}

fn key_file(dir: &Path, name: &str, len: usize, mode: u32) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, vec![7u8; len]).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p
}

#[test]
fn slack_action_key_single_purpose() {
    // contract: SEC-010
    let dir = std::env::temp_dir().join(format!("fort-slack-key-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // A non-default keys_dir works.
    let good = key_file(&dir.join("custom-keys"), "slack-action.key", 32, 0o600);
    let attest = key_file(&dir.join("custom-keys"), "attest.key", 32, 0o600);
    assert!(ActionKey::load(&good, std::slice::from_ref(&attest)).is_ok());
    // Another key's file is refused, by its path or through a link to it.
    assert!(ActionKey::load(&attest, std::slice::from_ref(&attest)).is_err());
    let link = dir.join("link.key");
    std::os::unix::fs::symlink(&attest, &link).unwrap();
    assert!(ActionKey::load(&link, std::slice::from_ref(&attest)).is_err());
    // A hard link is the same file under another name: refused by its inode.
    let hard = dir.join("custom-keys").join("hard.key");
    std::fs::hard_link(&attest, &hard).unwrap();
    assert!(ActionKey::load(&hard, std::slice::from_ref(&attest)).is_err());
    // A wider mode, another length, or a directory is refused.
    let open = key_file(&dir, "open.key", 32, 0o644);
    let short = key_file(&dir, "short.key", 31, 0o600);
    let long = key_file(&dir, "long.key", 33, 0o600);
    for p in [&open, &short, &long, &dir] {
        assert!(ActionKey::load(p, &[]).is_err(), "{}", p.display());
    }
    // The MAC is domain-separated: the same key's HMAC without the prefix never verifies.
    let segment = VALUE.split('.').nth(1).unwrap();
    let mut plain = <Hmac<Sha256> as KeyInit>::new_from_slice(&[0x20; 32]).unwrap();
    plain.update(segment.as_bytes());
    let undomained = format!(
        "v1.{segment}.{}",
        URL_SAFE_NO_PAD.encode(plain.finalize().into_bytes())
    );
    assert_eq!(
        verify_value(&undomained, &key(), BEFORE),
        Err(MacError::BadMac)
    );
    // Its Debug never shows the bytes.
    assert_eq!(format!("{:?}", key()), "ActionKey([redacted])");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nonces_are_sixteen_alphanumerics() {
    let a = new_nonce().unwrap();
    let b = new_nonce().unwrap();
    assert_eq!(a.len(), 16);
    assert!(a.bytes().all(|c| c.is_ascii_alphanumeric()));
    assert_ne!(a, b);
}

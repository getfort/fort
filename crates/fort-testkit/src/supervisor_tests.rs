use fort_core::TimestampMs;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};

use super::{Claims, TokenMinter};

#[test]
fn from_pem_signs_with_the_loaded_ed25519_key() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let pem = key.serialize_pem();
    let minter = TokenMinter::from_pem("0123456789abcdef", pem.as_bytes()).unwrap();
    assert_eq!(
        minter.public_pem,
        key.public_key_pem(),
        "the derived public half"
    );
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let claims = Claims::supervisor("sb-1", TimestampMs::from_millis(now_ms.try_into().unwrap()));
    let token = minter.sign(&claims.header(&minter), &claims.body).unwrap();
    let mut v = Validation::new(Algorithm::EdDSA);
    v.set_audience(&["urn:openshell:extension:middleware:fort-mcp"]);
    v.set_issuer(&["openshell-gateway:fort"]);
    let public = DecodingKey::from_ed_pem(key.public_key_pem().as_bytes()).unwrap();
    let got = jsonwebtoken::decode::<Map<String, Value>>(&token, &public, &v).unwrap();
    assert_eq!(got.header.kid.as_deref(), Some("0123456789abcdef"));
    assert_eq!(got.claims["sandbox_id"], "sb-1");
    // Debug names the kid only.
    let shown = format!("{minter:?}");
    assert!(
        shown.contains("0123456789abcdef") && !shown.contains("PRIVATE"),
        "{shown}"
    );
}

#[test]
fn from_pem_refuses_a_key_that_is_not_ed25519() {
    let p256 = rcgen::KeyPair::generate().unwrap().serialize_pem();
    let err = TokenMinter::from_pem("k", p256.as_bytes()).unwrap_err();
    assert!(err.to_string().contains("not Ed25519"), "{err}");
    assert!(!err.to_string().contains("BEGIN"), "{err}");
    // A failure never echoes what it was given.
    let junk = TokenMinter::from_pem("k", b"junk-key-bytes-7f3a").unwrap_err();
    assert!(!junk.to_string().contains("7f3a"), "{junk}");
}

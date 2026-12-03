use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{DecodingKey, Validation, decode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::super::FakeIdp;
use super::*;

/// A plain HTTP/1.1 request: (status, JSON body).
async fn http(idp: &FakeIdp, method: &str, path: &str, form: &str) -> (u16, Value) {
    let mut s = TcpStream::connect(idp.addr()).await.unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: idp\r\nConnection: close\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
        form.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).await.unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    (
        head[9..12].parse().unwrap(),
        serde_json::from_str(body).unwrap_or(Value::Null),
    )
}

async fn start(idp: &FakeIdp, extra: &str) -> (String, String) {
    let (status, v) = http(
        idp,
        "POST",
        "/device",
        &format!("client_id=fort&scope=openid{extra}"),
    )
    .await;
    assert_eq!(status, 200);
    (
        v["device_code"].as_str().unwrap().into(),
        v["user_code"].as_str().unwrap().into(),
    )
}

async fn poll(idp: &FakeIdp, device_code: &str) -> (u16, Value) {
    let form = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id=fort&device_code={device_code}"
    );
    http(idp, "POST", "/token", &form).await
}

/// The ID token's claims, checked against the published key and audience `fort`.
async fn claims(idp: &FakeIdp, id_token: &str) -> Value {
    let (_, set) = http(idp, "GET", "/jwks", "").await;
    let set: JwkSet = serde_json::from_value(set).unwrap();
    let key = DecodingKey::from_jwk(&set.keys[0]).unwrap();
    let mut v = Validation::new(Algorithm::RS256);
    v.set_audience(&["fort"]);
    v.set_issuer(&[idp.issuer()]);
    decode::<Value>(id_token, &key, &v).unwrap().claims
}

#[tokio::test]
async fn idp_device_discovery_lists_endpoints() {
    let idp = FakeIdp::start().await.unwrap();
    let (_, doc) = http(&idp, "GET", "/.well-known/openid-configuration", "").await;
    assert_eq!(
        doc["device_authorization_endpoint"],
        format!("{}/device", idp.issuer())
    );
    assert_eq!(doc["token_endpoint"], format!("{}/token", idp.issuer()));
}

#[tokio::test]
async fn idp_device_pending_then_approved() {
    let idp = FakeIdp::start().await.unwrap();
    let (code, user) = start(&idp, "&nonce=n-123&max_age=0").await;
    let last = idp.last_device_request().unwrap();
    assert_eq!(
        (last["nonce"].as_str(), last["max_age"].as_str()),
        ("n-123", "0")
    );
    let (status, err) = poll(&idp, &code).await;
    assert_eq!(
        (status, err["error"].as_str()),
        (400, Some("authorization_pending"))
    );
    assert!(idp.approve(&user, "alice"));
    idp.advance(Duration::from_secs(121));
    let (status, tokens) = poll(&idp, &code).await;
    assert_eq!(status, 200);
    let c = claims(&idp, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(
        (c["sub"].as_str(), c["nonce"].as_str()),
        (Some("alice"), Some("n-123"))
    );
    let (auth, iat) = (c["auth_time"].as_u64().unwrap(), c["iat"].as_u64().unwrap());
    assert!(
        iat - auth >= 121,
        "auth_time is the approval, not the redemption"
    );
    assert!(tokens["refresh_token"].is_string() && tokens["access_token"].is_string());
    assert_eq!(
        poll(&idp, &code).await.1["error"],
        "invalid_grant",
        "a code works once"
    );
    assert!(!idp.approve("NOPE-NOPE", "alice"));
}

#[tokio::test]
async fn idp_device_omits_nonce_and_auth_time() {
    let idp = FakeIdp::start().await.unwrap();
    idp.set_omit_nonce(true);
    idp.set_omit_auth_time(true);
    let (code, user) = start(&idp, "&nonce=n-1").await;
    idp.approve(&user, "bob");
    let (_, tokens) = poll(&idp, &code).await;
    let c = claims(&idp, tokens["id_token"].as_str().unwrap()).await;
    assert!(c.get("nonce").is_none() && c.get("auth_time").is_none());
}

#[tokio::test]
async fn idp_device_denied_expired_and_unknown() {
    let idp = FakeIdp::start().await.unwrap();
    let (code, user) = start(&idp, "").await;
    assert!(idp.deny(&user));
    assert_eq!(poll(&idp, &code).await.1["error"], "access_denied");
    idp.set_device_expires_in(60);
    let (code, _) = start(&idp, "").await;
    idp.advance(Duration::from_secs(61));
    assert_eq!(poll(&idp, &code).await.1["error"], "expired_token");
    assert_eq!(
        poll(&idp, "fake-device-unknown").await.1["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn idp_device_refresh() {
    let idp = FakeIdp::start().await.unwrap();
    let (code, user) = start(&idp, "&nonce=n-2").await;
    idp.approve(&user, "carol");
    let (_, first) = poll(&idp, &code).await;
    let rt = first["refresh_token"].as_str().unwrap();
    let (status, again) = http(
        &idp,
        "POST",
        "/token",
        &format!("grant_type=refresh_token&refresh_token={rt}"),
    )
    .await;
    assert_eq!(status, 200);
    let c = claims(&idp, again["id_token"].as_str().unwrap()).await;
    assert_eq!(c["sub"], "carol");
    assert!(
        c.get("nonce").is_none(),
        "a refreshed ID token carries no nonce"
    );
    let bad = http(
        &idp,
        "POST",
        "/token",
        "grant_type=refresh_token&refresh_token=x",
    )
    .await;
    assert_eq!(
        (bad.0, bad.1["error"].as_str()),
        (400, Some("invalid_grant"))
    );
}

#[tokio::test]
async fn idp_device_offline() {
    let idp = FakeIdp::start().await.unwrap();
    idp.set_offline(true);
    assert_eq!(http(&idp, "POST", "/device", "client_id=fort").await.0, 503);
    assert_eq!(
        http(&idp, "POST", "/token", "grant_type=refresh_token")
            .await
            .0,
        503
    );
}

/// The header and claims of an ID token, unchecked.
fn parts(id_token: &str) -> (Value, Value) {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut it = id_token.split('.');
    let mut part = || {
        let raw = URL_SAFE_NO_PAD.decode(it.next().unwrap()).unwrap();
        serde_json::from_slice::<Value>(&raw).unwrap()
    };
    (part(), part())
}

#[tokio::test]
async fn token_fault_switches() {
    let idp = FakeIdp::start().await.unwrap();
    let issue = async |fault| {
        idp.set_token_fault(fault);
        let (code, user) = start(&idp, "&nonce=n-7").await;
        idp.approve(&user, "carol");
        poll(&idp, &code).await.1["id_token"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let t = issue(Some(TokenFault::WrongNonce)).await;
    assert_ne!(claims(&idp, &t).await["nonce"], "n-7");
    let t = issue(Some(TokenFault::WrongAudience)).await;
    assert_eq!(parts(&t).1["aud"], "other-client");
    let t = issue(Some(TokenFault::AlgNone)).await;
    assert_eq!(
        (parts(&t).0["alg"].as_str(), t.ends_with('.')),
        (Some("none"), true)
    );
    let t = issue(Some(TokenFault::BadSignature)).await;
    assert_eq!(parts(&t).0["kid"], "unpublished");
    // Cleared, tokens are good again.
    let t = issue(None).await;
    assert_eq!(claims(&idp, &t).await["nonce"], "n-7");
}

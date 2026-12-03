#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests: a failed setup should panic"
)]

use std::time::Duration;

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{DecodingKey, Validation, decode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::super::FakeIdp;
use super::*;

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const REDIRECT: &str = "https://console.example/auth/callback";

/// A plain HTTP/1.1 request: (status, `location` header, JSON body).
async fn http(idp: &FakeIdp, method: &str, path: &str, form: &str) -> (u16, String, Value) {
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
    let location = head
        .lines()
        .find_map(|l| l.strip_prefix("location: ").map(str::to_owned))
        .unwrap_or_default();
    let body = serde_json::from_str(body).unwrap_or(Value::Null);
    (head[9..12].parse().unwrap(), location, body)
}

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// `/authorize` for `client` with the standard verifier: (status, location).
async fn authorize_as(idp: &FakeIdp, client: &str) -> (u16, String) {
    let q = format!(
        "/authorize?response_type=code&client_id={client}&redirect_uri={}&scope=openid\
         &state=st%2F1&nonce=n-1&code_challenge={}&code_challenge_method=S256",
        encode(REDIRECT),
        challenge(VERIFIER)
    );
    let (status, location, _) = http(idp, "GET", &q, "").await;
    (status, location)
}

/// The code from a successful `/authorize`.
async fn code(idp: &FakeIdp) -> String {
    let (status, location) = authorize_as(idp, "fort").await;
    assert_eq!(status, 302);
    let query = location.strip_prefix(&format!("{REDIRECT}?code=")).unwrap();
    let (code, state) = query.split_once("&state=").unwrap();
    assert_eq!(state, "st%2F1");
    code.to_owned()
}

async fn exchange(idp: &FakeIdp, code: &str, verifier: &str, client: &str) -> (u16, Value) {
    let form = format!(
        "grant_type=authorization_code&code={code}&code_verifier={verifier}\
         &client_id={client}&redirect_uri={}",
        encode(REDIRECT)
    );
    let (status, _, body) = http(idp, "POST", "/token", &form).await;
    (status, body)
}

async fn refresh(idp: &FakeIdp, token: &str) -> (u16, Value) {
    let form = format!("grant_type=refresh_token&refresh_token={token}&client_id=fort");
    let (status, _, body) = http(idp, "POST", "/token", &form).await;
    (status, body)
}

/// A token's claims, checked against the published key and audience `aud`.
async fn claims(idp: &FakeIdp, token: &str, aud: &str) -> Value {
    let (_, _, set) = http(idp, "GET", "/jwks", "").await;
    let set: JwkSet = serde_json::from_value(set).unwrap();
    let key = DecodingKey::from_jwk(&set.keys[0]).unwrap();
    let mut v = Validation::new(Algorithm::RS256);
    v.set_audience(&[aud]);
    v.set_issuer(&[idp.issuer()]);
    decode::<Value>(token, &key, &v).unwrap().claims
}

#[tokio::test]
async fn idp_code_happy_path_and_refresh() {
    let idp = FakeIdp::start().await.unwrap();
    let (_, _, doc) = http(&idp, "GET", "/.well-known/openid-configuration", "").await;
    assert_eq!(
        doc["authorization_endpoint"],
        format!("{}/authorize", idp.issuer())
    );
    let (status, location) = authorize_as(&idp, "fort").await;
    assert_eq!(status, 302);
    assert_eq!(
        location,
        format!("{REDIRECT}?error=access_denied&state=st%2F1")
    );
    assert_eq!(idp.last_authorize_request().unwrap()["nonce"], "n-1");

    idp.set_login_subject(Some("alice"));
    idp.set_access_audience(Some(json!("api")));
    let code = code(&idp).await;
    let (status, body) = exchange(&idp, &code, VERIFIER, "fort").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(idp.last_token_request().unwrap()["code"], code);
    let id = claims(&idp, body["id_token"].as_str().unwrap(), "fort").await;
    assert_eq!(
        (id["sub"].as_str(), id["azp"].as_str()),
        (Some("alice"), Some("fort"))
    );
    assert_eq!(id["nonce"], "n-1");
    assert_eq!(
        id["exp"].as_u64().unwrap() - id["iat"].as_u64().unwrap(),
        3600
    );
    let access = body["access_token"].as_str().unwrap();
    assert_eq!(claims(&idp, access, "api").await["groups"], json!(["sre"]));

    let rt = body["refresh_token"].as_str().unwrap();
    let (status, again) = refresh(&idp, rt).await;
    assert_eq!(status, 200, "{again}");
    let id = claims(&idp, again["id_token"].as_str().unwrap(), "fort").await;
    assert!(id.get("nonce").is_none(), "no nonce on refresh");
    claims(&idp, again["access_token"].as_str().unwrap(), "api").await;

    idp.set_refresh_omit_id_token(true);
    let (status, again) = refresh(&idp, rt).await;
    assert_eq!(status, 200);
    assert!(again.get("id_token").is_none() && again["access_token"].is_string());

    idp.fail_next_refresh();
    assert_eq!(refresh(&idp, rt).await.0, 400);
    assert_eq!(refresh(&idp, rt).await.0, 200, "only the next one fails");
}

#[tokio::test]
async fn idp_code_pkce_reuse_client_and_age() {
    let idp = FakeIdp::start().await.unwrap();
    idp.set_login_subject(Some("alice"));
    let wrong = "x".repeat(43);
    let (status, body) = exchange(&idp, &code(&idp).await, &wrong, "fort").await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );

    let c = code(&idp).await;
    assert_eq!(exchange(&idp, &c, VERIFIER, "fort").await.0, 200);
    assert_eq!(exchange(&idp, &c, VERIFIER, "fort").await.0, 400, "reused");

    idp.set_code_clients(&["fort", "web"]);
    assert_eq!(
        exchange(&idp, &code(&idp).await, VERIFIER, "web").await.0,
        400
    );
    assert_eq!(authorize_as(&idp, "other").await.0, 400, "unknown client");

    let c = code(&idp).await;
    idp.advance(Duration::from_secs(61));
    assert_eq!(exchange(&idp, &c, VERIFIER, "fort").await.0, 400, "too old");

    idp.require_client_secret("fort", "s3cret");
    let c = code(&idp).await;
    assert_eq!(
        exchange(&idp, &c, VERIFIER, "fort").await.0,
        400,
        "no secret"
    );
    let form = format!(
        "grant_type=authorization_code&code={}&code_verifier={VERIFIER}&client_id=fort\
         &client_secret=s3cret&redirect_uri={}",
        code(&idp).await,
        encode(REDIRECT)
    );
    assert_eq!(http(&idp, "POST", "/token", &form).await.0, 200);
}

#[tokio::test]
async fn idp_code_switches_shape_the_id_token() {
    let idp = FakeIdp::start().await.unwrap();
    idp.set_login_subject(Some("bob"));
    idp.set_code_id_token_aud(Some(json!(["fort", "account"])));
    idp.set_code_nonce(CodeNonce::Fixed("other".into()));
    idp.set_code_token_ttl(120);
    let (_, body) = exchange(&idp, &code(&idp).await, VERIFIER, "fort").await;
    let id = claims(&idp, body["id_token"].as_str().unwrap(), "account").await;
    assert_eq!(
        (id["nonce"].as_str(), id["azp"].as_str()),
        (Some("other"), Some("fort"))
    );
    assert_eq!(
        id["exp"].as_u64().unwrap() - id["iat"].as_u64().unwrap(),
        120
    );
    idp.set_code_nonce(CodeNonce::Omit);
    let (_, body) = exchange(&idp, &code(&idp).await, VERIFIER, "fort").await;
    let id = claims(&idp, body["id_token"].as_str().unwrap(), "fort").await;
    assert!(id.get("nonce").is_none());
    let bad = "/authorize?response_type=code&client_id=fort&redirect_uri=x&state=s\
               &code_challenge=short&code_challenge_method=S256";
    assert_eq!(http(&idp, "GET", bad, "").await.0, 400);
}

#[tokio::test]
async fn idp_code_hold_and_release() {
    let idp = FakeIdp::start().await.unwrap();
    idp.set_login_subject(Some("alice"));
    let c = code(&idp).await;
    let hold = idp.hold_token_requests();
    assert!(!hold.seen());
    let addr_idp = &idp;
    let exchange = exchange(addr_idp, &c, VERIFIER, "fort");
    tokio::pin!(exchange);
    tokio::select! {
        _ = &mut exchange => panic!("answered while held"),
        () = hold.wait_seen() => {}
    }
    assert!(hold.seen());
    // Other routes still answer while a token request waits.
    let (status, _, _) = http(&idp, "GET", "/jwks", "").await;
    assert_eq!(status, 200);
    hold.release();
    assert_eq!(exchange.await.0, 200);
    idp.set_offline(true);
    assert_eq!(refresh(&idp, "unknown").await.0, 503);
}

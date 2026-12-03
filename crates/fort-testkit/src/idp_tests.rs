use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{DecodingKey, Validation, decode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::*;

/// A plain HTTP/1.1 GET: (status, `cache-control` header, body).
async fn get(idp: &FakeIdp, path: &str) -> (u16, Option<String>, String) {
    let mut s = TcpStream::connect(idp.addr()).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: idp\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).await.unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status = head[9..12].parse().unwrap();
    let cache = head.lines().find_map(|l| {
        l.to_ascii_lowercase()
            .strip_prefix("cache-control: ")
            .map(str::to_owned)
    });
    (status, cache, body.to_owned())
}

async fn published(idp: &FakeIdp) -> JwkSet {
    let (status, _, body) = get(idp, "/jwks").await;
    assert_eq!(status, 200);
    serde_json::from_str(&body).unwrap()
}

#[tokio::test]
async fn idp_discovery_names_issuer_and_jwks() {
    let idp = FakeIdp::start().await.unwrap();
    let (status, _, body) = get(&idp, "/.well-known/openid-configuration").await;
    assert_eq!(status, 200);
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["issuer"], idp.issuer());
    assert_eq!(doc["jwks_uri"], format!("{}/jwks", idp.issuer()));
    assert!(!idp.issuer().ends_with('/'));
}

#[tokio::test]
async fn idp_minted_token_verifies_and_rotation_replaces_the_key() {
    let idp = FakeIdp::start().await.unwrap();
    let claims = idp.valid_claims("alice", 1_800_000_000);
    let token = idp.mint(&claims).unwrap();
    let set = published(&idp).await;
    assert_eq!(set.keys.len(), 1);
    let key = DecodingKey::from_jwk(set.find("k1").unwrap()).unwrap();
    let mut v = Validation::new(Algorithm::RS256);
    v.validate_exp = false;
    v.set_audience(&["fort"]);
    let got = decode::<Value>(&token, &key, &v).unwrap();
    assert_eq!(got.claims["sub"], "alice");
    assert_eq!(got.header.kid.as_deref(), Some("k1"));

    assert_eq!(idp.rotate().unwrap(), "k2");
    let set = published(&idp).await;
    assert!(set.find("k1").is_none() && set.find("k2").is_some());
    let unpublished = idp.sign_with_unpublished(&claims).unwrap();
    let header = jsonwebtoken::decode_header(&unpublished).unwrap();
    assert!(set.find(header.kid.as_deref().unwrap()).is_none());
    assert_eq!(idp.jwks_fetches(), 2);
}

#[tokio::test]
async fn idp_offline_and_cache_control() {
    let idp = FakeIdp::start().await.unwrap();
    idp.set_cache_max_age(Some(600));
    let (_, cache, _) = get(&idp, "/jwks").await;
    assert_eq!(cache.as_deref(), Some("public, max-age=600"));
    idp.set_offline(true);
    assert_eq!(get(&idp, "/jwks").await.0, 503);
    assert_eq!(get(&idp, "/.well-known/openid-configuration").await.0, 503);
    idp.set_offline(false);
    assert_eq!(get(&idp, "/jwks").await.0, 200);
    assert_eq!(idp.jwks_fetches(), 3);
}

#[test]
fn idp_unsigned_token_has_three_segments() {
    let t = FakeIdp::mint_unsigned(&json!({"alg": "none"}), &json!({"sub": "x"}));
    assert_eq!(t.split('.').count(), 3);
    assert!(t.ends_with('.'));
}

// M18a Q5: `fort up` accepts only an https issuer, so the e2e harness serves the IdP over TLS.
#[tokio::test]
async fn fake_idp_tls_issuer() {
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore, crypto};

    let (tls, _ca_pem) = TlsConfig::generate(&[]).unwrap();
    let idp = FakeIdp::start_tls(&tls).await.unwrap();
    assert_eq!(idp.issuer(), format!("https://{}", idp.addr()));
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(tls.ca_der().to_vec()))
        .unwrap();
    let client =
        ClientConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    let tcp = TcpStream::connect(idp.addr()).await.unwrap();
    let name = ServerName::try_from("127.0.0.1").unwrap();
    let mut s = TlsConnector::from(Arc::new(client))
        .connect(name, tcp)
        .await
        .unwrap();
    let req =
        "GET /.well-known/openid-configuration HTTP/1.1\r\nHost: idp\r\nConnection: close\r\n\r\n";
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).await.unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let doc: Value = serde_json::from_str(body).unwrap();
    assert_eq!(doc["issuer"], idp.issuer());
    assert!(idp.issuer().starts_with("https://127.0.0.1:"));
    // The plain constructor is unchanged.
    assert!(
        FakeIdp::start()
            .await
            .unwrap()
            .issuer()
            .starts_with("http://")
    );
}

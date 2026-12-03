use std::fmt::Write as _;
use std::time::SystemTime;

use jsonwebtoken::{EncodingKey, Header};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, crypto};

use super::*;
use crate::fake_sts::sigv4;

const HOSTS: [&str; 3] = [
    "api.anthropic.com",
    "sts.amazonaws.com",
    "oauth2.googleapis.com",
];

fn base() -> Credentials {
    Credentials {
        access_key: "AKIAFAKEBASE".into(),
        secret: "base-secret".into(),
        session_token: None,
    }
}

async fn server(accounts: Vec<ServiceAccountKey>) -> FakeModelServer {
    server_with(accounts, base()).await
}

async fn server_with(accounts: Vec<ServiceAccountKey>, aws_base: Credentials) -> FakeModelServer {
    FakeModelServer::start(ModelServerConfig {
        hosts: HOSTS.map(String::from).to_vec(),
        bind: "127.0.0.1:0".parse().unwrap(),
        anthropic_key: "sk-ant-marker".into(),
        openai_key: "sk-openai".into(),
        azure_key: "azure-key".into(),
        azure_deployments: vec!["gpt".into()],
        aws_base,
        google_accounts: accounts,
    })
    .await
    .unwrap()
}

fn client(trust: Option<&[u8]>) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    if let Some(der) = trust {
        roots.add(CertificateDer::from(der.to_vec())).unwrap();
    }
    let provider = Arc::new(crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

/// One HTTP/1.1 request over TLS to `host` (SNI and `Host`): (status, body).
/// One request over TLS; the status and body of the response.
///
/// It reads while it writes: the server may answer and stop reading before the body is all
/// sent (413 for a body over 1 MiB), so a write still pending, or failing, once the response
/// is read is dropped (SPA-497).
async fn send(
    s: &FakeModelServer,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> std::io::Result<(u16, String)> {
    let tcp = TcpStream::connect(s.addr()).await?;
    let name = ServerName::try_from(host.to_owned()).unwrap();
    let tls = client(Some(s.ca_der())).connect(name, tcp).await?;
    let mut head = format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    let _ = write!(head, "Content-Length: {}\r\n", body.len());
    for (k, v) in headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    let (mut rd, mut wr) = tokio::io::split(tls);
    let write = async move {
        wr.write_all(format!("{head}\r\n").as_bytes()).await?;
        wr.write_all(body).await?;
        // tokio-rustls may hold encrypted bytes until flushed.
        wr.flush().await
    };
    let mut raw = Vec::new();
    let read = rd.read_to_end(&mut raw);
    tokio::pin!(write, read);
    let mut writing = true;
    loop {
        tokio::select! {
            // The server may close without close_notify; what was read is the response.
            _ = &mut read => break,
            _ = &mut write, if writing => writing = false,
        }
    }
    let raw = String::from_utf8_lossy(&raw);
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    Ok((
        head.get(9..12).unwrap_or("0").parse().unwrap(),
        body.to_owned(),
    ))
}

fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// The headers of a `SigV4`-signed request over `body` for `service`, `skew` seconds off now.
fn signed_headers(
    host: &str,
    path: &str,
    body: &[u8],
    service: &str,
    c: &Credentials,
    skew: i64,
) -> Vec<(String, String)> {
    let off = Duration::from_secs(skew.unsigned_abs());
    let at = if skew >= 0 {
        SystemTime::now() + off
    } else {
        SystemTime::now() - off
    };
    let date = fake_sts::amz_date(at, true);
    let mut headers = h(&[("host", host), ("x-amz-date", &date)]);
    if let Some(t) = &c.session_token {
        headers.push(("x-amz-security-token".into(), t.clone()));
    }
    let input = sigv4::SigningInput {
        method: "POST",
        path,
        query: "",
        headers: &headers,
        body,
        amz_date: &date,
        region: "us-east-1",
        service,
    };
    let auth = sigv4::sign(&input, c);
    headers.retain(|(k, _)| k != "host");
    headers.push(("authorization".into(), auth));
    headers
}

/// A `SigV4`-signed request for `service`, `skew` seconds off now.
async fn signed(
    s: &FakeModelServer,
    (host, path): (&str, &str),
    body: &[u8],
    service: &str,
    c: &Credentials,
    skew: i64,
) -> (u16, String) {
    let headers = signed_headers(host, path, body, service, c, skew);
    send(s, host, path, &headers, body).await.unwrap()
}

fn between<'a>(xml: &'a str, tag: &str) -> &'a str {
    let start = xml.find(&format!("<{tag}>")).unwrap() + tag.len() + 2;
    let end = xml.find(&format!("</{tag}>")).unwrap();
    &xml[start..end]
}

#[tokio::test]
async fn model_server_checks_marker_key() {
    // contract: PRV-002
    let s = &server(vec![]).await;
    let host = "api.anthropic.com";
    let call = |key: Option<&str>| {
        let hs = key.map(|k| h(&[("x-api-key", k)])).unwrap_or_default();
        async move { send(s, host, "/v1/messages", &hs, b"{}").await.unwrap().0 }
    };
    assert_eq!(call(Some("sk-ant-marker")).await, 200);
    assert_eq!(call(Some("sk-ant-wrong")).await, 401);
    assert_eq!(call(None).await, 401);
    assert!(s.saw("sk-ant-marker") && !s.saw("never-sent"));
    let cfg = format!("{:?}", s.inner.cfg);
    assert!(!cfg.contains("sk-ant") && !cfg.contains("sk-openai") && !cfg.contains("azure-key"));
    let seen = s.requests();
    assert_eq!((seen[0].kind, seen[0].status), (Kind::Anthropic, 200));
    assert_eq!(seen[0].host.as_deref(), Some(host));
    assert!(!format!("{:?}", seen[0]).contains("sk-ant"));
}

#[tokio::test]
async fn model_server_openai_bearer_and_azure_api_key() {
    // contract: PRV-002
    let s = &server(vec![]).await;
    let host = "127.0.0.1";
    let openai = |v: &str| h(&[("authorization", v)]);
    let path = "/v1/chat/completions";
    assert_eq!(
        send(s, host, path, &openai("Bearer sk-openai"), b"{}")
            .await
            .unwrap()
            .0,
        200
    );
    assert_eq!(
        send(s, host, path, &openai("Bearer nope"), b"{}")
            .await
            .unwrap()
            .0,
        401
    );
    let azure = |d: &str, k: &str| {
        let (path, hs) = (
            format!("/openai/deployments/{d}/chat/completions"),
            h(&[("api-key", k)]),
        );
        async move { send(s, host, &path, &hs, b"{}").await.unwrap().0 }
    };
    assert_eq!(azure("gpt", "azure-key").await, 200);
    assert_eq!(azure("gpt", "nope").await, 401);
    assert_eq!(azure("other", "azure-key").await, 404);
}

#[tokio::test]
async fn model_server_bedrock_sigv4_minted() {
    // contract: PRV-002
    let s = &server(vec![]).await;
    let sts = "sts.amazonaws.com";
    let form = b"Action=AssumeRole&RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Ffort&RoleSessionName=f";
    let (status, xml) = signed(s, (sts, "/"), form, "sts", &base(), 0).await;
    assert_eq!(status, 200, "{xml}");
    let minted = Credentials {
        access_key: between(&xml, "AccessKeyId").to_owned(),
        secret: between(&xml, "SecretAccessKey").to_owned(),
        session_token: Some(between(&xml, "SessionToken").to_owned()),
    };
    assert!(minted.access_key.starts_with("ASIA"));
    let host = "127.0.0.1";
    let path = "/model/anthropic.claude-v2/invoke";
    let invoke = |c: Credentials, skew| async move {
        signed(s, (host, path), b"{\"prompt\":1}", "bedrock", &c, skew)
            .await
            .0
    };
    assert_eq!(invoke(minted.clone(), 0).await, 200);
    assert_eq!(
        invoke(base(), 0).await,
        403,
        "base credentials are not minted"
    );
    let no_token = Credentials {
        session_token: None,
        ..minted.clone()
    };
    assert_eq!(invoke(no_token, 0).await, 403);
    assert_eq!(invoke(minted.clone(), -16 * 60).await, 403, "16 min skew");
    // A body changed after signing; a body over 1 MiB, never checked as empty.
    let hs = signed_headers(host, path, b"{}", "bedrock", &minted, 0);
    assert_eq!(send(s, host, path, &hs, b"{\"x\":2}").await.unwrap().0, 403);
    let hs = signed_headers(host, path, b"", "bedrock", &minted, 0);
    let big = vec![b'x'; (1 << 20) + 1];
    assert_eq!(send(s, host, path, &hs, &big).await.unwrap().0, 413);
}

#[tokio::test]
async fn model_server_oversized_body_is_answered_while_sending() {
    // SPA-497: the server refuses a body over 1 MiB without reading the rest. A body far
    // larger than any socket buffer keeps the helper's write pending while the 413 arrives;
    // a helper that writes everything before it reads would wait for ever.
    let s = &server(vec![]).await;
    let (host, path) = ("127.0.0.1", "/model/anthropic.claude-v2/invoke");
    let hs = signed_headers(host, path, b"", "bedrock", &base(), 0);
    let huge = vec![b'x'; 32 << 20];
    let sent = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        send(s, host, path, &hs, &huge),
    )
    .await
    .expect("the helper waited on a write the server will never read");
    assert_eq!(sent.unwrap().0, 413);
}

#[tokio::test]
async fn model_server_sts_refuses_unsigned() {
    // contract: PRV-002
    let s = &server(vec![]).await;
    let form = b"Action=AssumeRole";
    assert_eq!(
        send(s, "sts.amazonaws.com", "/", &[], form)
            .await
            .unwrap()
            .0,
        403
    );
    let stranger = Credentials {
        access_key: "AKIAOTHER".into(),
        ..base()
    };
    let (status, _) = signed(s, ("sts.amazonaws.com", "/"), form, "sts", &stranger, 0).await;
    assert_eq!(status, 403);
}

#[tokio::test]
async fn model_server_vertex_token() {
    // contract: PRV-002
    let sa = ServiceAccountKey::generate("fort@proj.iam.gserviceaccount.com").unwrap();
    let other = ServiceAccountKey::generate("fort@proj.iam.gserviceaccount.com").unwrap();
    let s = &server(vec![sa.clone()]).await;
    let assertion = |key: &ServiceAccountKey, aud: &str| {
        let json: Value = serde_json::from_str(&key.key_json).unwrap();
        let pem = json["private_key"].as_str().unwrap();
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // A `future:` audience prefix stands for an assertion issued a day ahead.
        let (aud, now) = aud
            .strip_prefix("future:")
            .map_or((aud, now), |a| (a, now + 86_400));
        let mut claims = json!({"iss": sa.email, "aud": aud, "iat": now, "exp": now + 3600,
            "scope": "https://www.googleapis.com/auth/cloud-platform"});
        if aud.is_empty() {
            claims.as_object_mut().unwrap().remove("aud");
        }
        let enc = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
        jsonwebtoken::encode(&Header::new(jsonwebtoken::Algorithm::RS256), &claims, &enc).unwrap()
    };
    let exchange = |a: String| async move {
        let body = format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={a}"
        );
        send(s, "oauth2.googleapis.com", "/token", &[], body.as_bytes())
            .await
            .unwrap()
    };
    let (status, body) = exchange(assertion(&sa, fake_sts::GOOGLE_TOKEN_URL)).await;
    assert_eq!(status, 200, "{body}");
    let token: Value = serde_json::from_str(&body).unwrap();
    let bearer = format!("Bearer {}", token["access_token"].as_str().unwrap());
    let base = "/v1/projects/p/locations/us-east5/publishers/anthropic/models";
    let predict = |model: &str, auth: &str| {
        let (path, hs) = (format!("{base}/{model}"), h(&[("authorization", auth)]));
        async move { send(s, "127.0.0.1", &path, &hs, b"{}").await.unwrap().0 }
    };
    assert_eq!(predict("claude:rawPredict", &bearer).await, 200);
    assert_eq!(
        predict("claude:rawPredict", "Bearer ya29.made-up").await,
        401
    );
    assert_eq!(predict("claude:streamRawPredict", &bearer).await, 404);
    assert_eq!(predict("claude", &bearer).await, 404);
    assert_eq!(
        exchange(assertion(&other, fake_sts::GOOGLE_TOKEN_URL))
            .await
            .0,
        400
    );
    assert_eq!(exchange(assertion(&sa, "https://elsewhere")).await.0, 400);
    assert_eq!(exchange(assertion(&sa, "")).await.0, 400, "aud is required");
    let ahead = format!("future:{}", fake_sts::GOOGLE_TOKEN_URL);
    assert_eq!(
        exchange(assertion(&sa, &ahead)).await.0,
        400,
        "issued a day ahead"
    );
}

#[tokio::test]
async fn model_server_tls_names() {
    // contract: PRV-002
    let s = &server(vec![]).await;
    for host in HOSTS.into_iter().chain(["127.0.0.1"]) {
        let name = ServerName::try_from(host.to_owned()).unwrap();
        let tcp = TcpStream::connect(s.addr()).await.unwrap();
        assert!(
            client(Some(s.ca_der())).connect(name, tcp).await.is_ok(),
            "{host}"
        );
    }
    let name = ServerName::try_from("api.anthropic.com".to_owned()).unwrap();
    let tcp = TcpStream::connect(s.addr()).await.unwrap();
    assert!(
        client(None).connect(name, tcp).await.is_err(),
        "untrusted CA"
    );
    let unnamed = ServerName::try_from("evil.example".to_owned()).unwrap();
    let tcp = TcpStream::connect(s.addr()).await.unwrap();
    assert!(
        client(Some(s.ca_der()))
            .connect(unnamed, tcp)
            .await
            .is_err()
    );
    assert!(s.ca_pem().starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(
        s.addr().ip().is_loopback() && s.addr().port() != 0,
        "bound where configured"
    );
}

#[tokio::test]
async fn model_server_sts_checks_base_session_token() {
    // contract: PRV-002
    let profile = Credentials {
        session_token: Some("base-token".into()),
        ..base()
    };
    let s = &server_with(vec![], profile.clone()).await;
    let assume = |c: Credentials| async move {
        signed(
            s,
            ("sts.amazonaws.com", "/"),
            b"Action=AssumeRole",
            "sts",
            &c,
            0,
        )
        .await
        .0
    };
    assert_eq!(assume(profile.clone()).await, 200);
    assert_eq!(assume(base()).await, 403, "token missing");
    let wrong = Credentials {
        session_token: Some("other".into()),
        ..profile
    };
    assert_eq!(assume(wrong).await, 403, "token wrong");
}

fn config() -> ModelServerConfig {
    ModelServerConfig {
        hosts: HOSTS.map(String::from).to_vec(),
        bind: "127.0.0.1:0".parse().unwrap(),
        anthropic_key: "sk-ant-marker".into(),
        openai_key: "sk-openai".into(),
        azure_key: "azure-key".into(),
        azure_deployments: vec!["gpt".into()],
        aws_base: base(),
        google_accounts: Vec::new(),
    }
}

#[tokio::test]
async fn a_server_started_with_a_ca_is_trusted_through_that_ca() {
    // A CA the caller made (the e2e suite's run CA, trusted by its derived supervisor image).
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = rcgen::CertifiedIssuer::self_signed(params, key).unwrap();
    let (cert_pem, key_pem) = (ca.pem(), ca.key().serialize_pem());
    let s = FakeModelServer::start_with_ca(config(), &cert_pem, &key_pem)
        .await
        .unwrap();
    assert_eq!(s.ca_pem(), cert_pem);
    assert_eq!(s.ca_der(), ca.der().as_ref());
    // The handshake checks the leaf against the given CA, and against the host name.
    let (status, _) = send(&s, "api.anthropic.com", "/v1/messages", &[], b"{}")
        .await
        .unwrap();
    assert!(status > 0);
    // A fresh CA of another server does not vouch for it.
    let other = FakeModelServer::start(config()).await.unwrap();
    let tcp = TcpStream::connect(s.addr()).await.unwrap();
    let name = ServerName::try_from("api.anthropic.com".to_owned()).unwrap();
    assert!(
        client(Some(other.ca_der()))
            .connect(name, tcp)
            .await
            .is_err()
    );
    // A private key that is not one is refused rather than served.
    assert!(
        FakeModelServer::start_with_ca(config(), &cert_pem, "not a key")
            .await
            .is_err()
    );
}

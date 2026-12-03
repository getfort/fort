#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use super::*;
use crate::ops::doctor::Level;

/// The not-built page fort-console serves without the SPA.
const NOT_BUILT_PAGE: &str = "console not built: run cargo xtask console build, then rebuild fortd";

/// A `200` answer with `body`.
fn http_200(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Reads one request's head from `r`; the lines it read.
fn read_head(r: impl io::Read) -> Vec<String> {
    let mut lines = vec![];
    for line in BufReader::new(r).lines() {
        let Ok(line) = line else { break };
        if line.is_empty() {
            break;
        }
        lines.push(line);
    }
    lines
}

/// A plain HTTP server on loopback answering one request with `answer`; the request head
/// comes back on the channel.
fn plain_server(answer: String) -> (SocketAddr, mpsc::Receiver<Vec<String>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let head = read_head(s.try_clone().unwrap());
        let _ = s.write_all(answer.as_bytes());
        let _ = tx.send(head);
    });
    (addr, rx)
}

/// A self-signed certificate (DER and PEM) and its key.
fn cert(name: &str) -> (Vec<u8>, String, PrivateKeyDer<'static>) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    (cert.der().to_vec(), cert.pem(), der)
}

/// A TLS server on loopback serving `der` with `key` and answering one request with `answer`.
fn tls_server(der: Vec<u8>, key: PrivateKeyDer<'static>, answer: String) -> SocketAddr {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(der)], key)
        .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut s = rustls::StreamOwned::new(conn, tcp);
        // A refused handshake ends here: the client saw the error.
        let mut buf = [0_u8; 1024];
        let mut got = vec![];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        let _ = s.write_all(answer.as_bytes());
        s.conn.send_close_notify();
        let _ = s.flush();
    });
    addr
}

/// A loopback port nothing listens on.
fn closed_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

#[test]
fn d22_console_rows() {
    // disabled → info is d22's own row (doctor_host's `doctor_report_console_enabled`).
    plain_rows();
    tls_rows();
}

/// Plain HTTP on loopback: nothing listening, the not-built page, a built page, a bad status.
fn plain_rows() {
    // Nothing listening fails.
    let addr = closed_port();
    let row = probe(addr, "http://127.0.0.1:7451", None);
    assert_eq!(row.result, Level::Fail, "{row:?}");
    assert_eq!(row.detail, format!("not serving at {addr}"));
    assert_eq!(row.fix, "check journalctl -u fortd");

    // The not-built page on plain loopback warns; Host comes from public_url.
    let (addr, head) = plain_server(http_200(NOT_BUILT_PAGE));
    let row = probe(addr, "http://localhost:7451/", None);
    assert_eq!(row.result, Level::Warn, "{row:?}");
    assert_eq!(row.detail, "console not built");
    assert_eq!(row.fix, "rebuild fortd after cargo xtask console build");
    let head = head.recv_timeout(TIMEOUT).unwrap();
    assert_eq!(head[0], "GET / HTTP/1.1");
    assert!(head.iter().any(|l| l == "Host: localhost:7451"), "{head:?}");
    assert!(head.iter().any(|l| l == "Connection: close"), "{head:?}");

    // A built page on plain loopback is ok and names the redirect URI.
    let (addr, _) = plain_server(http_200("<!doctype html><title>Fort</title>"));
    let row = probe(addr, "http://127.0.0.1:7451/", None);
    assert_eq!(row.result, Level::Ok, "{row:?}");
    assert!(
        row.detail
            .ends_with("redirect URI http://127.0.0.1:7451/auth/callback"),
        "{row:?}"
    );

    // Another status fails.
    let (addr, _) = plain_server("HTTP/1.1 503 Service Unavailable\r\n\r\n".to_owned());
    assert_eq!(
        probe(addr, "http://127.0.0.1:7451", None).result,
        Level::Fail
    );
}

/// TLS pinned to the operator's certificate.
fn tls_rows() {
    // Over TLS with the operator's certificate: the not-built page warns, a built one is ok.
    let (der, _, key) = cert("console.example");
    let addr = tls_server(der.clone(), key.clone_key(), http_200(NOT_BUILT_PAGE));
    let row = probe(addr, "https://console.example:7451", Some(&der));
    assert_eq!(row.result, Level::Warn, "{row:?}");
    assert_eq!(row.detail, "console not built");
    let addr = tls_server(der.clone(), key.clone_key(), http_200("<!doctype html>"));
    let row = probe(addr, "https://console.example:7451/", Some(&der));
    assert_eq!(row.result, Level::Ok, "{row:?}");
    assert!(row.detail.contains("over TLS"), "{row:?}");
    assert!(
        row.detail
            .ends_with("redirect URI https://console.example:7451/auth/callback"),
        "{row:?}"
    );
    // The pin, not the name, is checked: an IP-literal public_url works the same.
    let addr = tls_server(der.clone(), key, http_200("<!doctype html>"));
    let row = probe(addr, "https://10.1.2.3:7451", Some(&der));
    assert_eq!(row.result, Level::Ok, "{row:?}");

    // A listener serving another certificate fails, as does plain HTTP where TLS is expected.
    let (other, _, other_key) = cert("console.example");
    let addr = tls_server(other, other_key, http_200("<!doctype html>"));
    let row = probe(addr, "https://console.example:7451", Some(&der));
    assert_eq!(row.result, Level::Fail, "{row:?}");
    assert_eq!(
        row.detail,
        "TLS to console.listen failed or served another certificate"
    );
    assert_eq!(row.fix, "check console.tls_cert and console.tls_key");
    let (addr, _) = plain_server(http_200("<!doctype html>"));
    let row = probe(addr, "https://console.example:7451", Some(&der));
    assert_eq!(row.result, Level::Fail, "{row:?}");
    assert!(row.detail.starts_with("TLS to console.listen"), "{row:?}");
}

#[test]
fn d22_pin_and_addresses() {
    let (der, pem, _) = cert("console.example");
    assert_eq!(first_cert(pem.as_bytes()), Some(der));
    assert_eq!(first_cert(b"not a pem"), None);
    let key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    assert_eq!(first_cert(key.as_bytes()), None);

    assert_eq!(
        dial("0.0.0.0:7451".parse().unwrap()),
        "127.0.0.1:7451".parse().unwrap()
    );
    assert_eq!(
        dial("[::]:7451".parse().unwrap()),
        "[::1]:7451".parse().unwrap()
    );
    assert_eq!(authority("https://[::1]:7451/"), Some("[::1]:7451"));
    assert_eq!(authority("nonsense"), None);
    assert_eq!(host_of("[::1]:7451"), "::1");
    assert_eq!(host_of("console.example:7451"), "console.example");
    assert_eq!(host_of("console.example"), "console.example");
}

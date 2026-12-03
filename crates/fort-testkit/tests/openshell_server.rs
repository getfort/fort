//! The re-exported `FakeOpenShellServer` starts from testkit and accepts the operator's mTLS
//! handshake (M08a; its behaviour tests live in `fort-openshell` with the feature on).

use std::sync::Arc;

use fort_testkit::openshell_server::{FakeOpenShellServer, FakeServerOptions};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::pem::PemObject as _;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, crypto};

#[tokio::test]
async fn openshell_server_starts_and_records_from_testkit() {
    let s = FakeOpenShellServer::start(FakeServerOptions::default())
        .await
        .unwrap();
    let c = s.certs();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(c.ca_pem.as_bytes()).unwrap())
        .unwrap();
    let chain = vec![CertificateDer::from_pem_slice(c.operator_cert_pem.as_bytes()).unwrap()];
    let key = PrivateKeyDer::from_pem_slice(c.operator_key_pem.as_bytes()).unwrap();
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)
            .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];

    let addr = s.endpoint().trim_start_matches("https://").to_owned();
    let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let name = ServerName::try_from(c.server_name.clone()).unwrap();
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    assert!(s.requests().is_empty() && s.sandboxes().is_empty());
    s.shutdown();
}

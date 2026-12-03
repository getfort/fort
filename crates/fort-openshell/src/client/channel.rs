//! The operator mTLS channel to the gateway (design/06 §3.12.6, D1; M0 L-B1). It carries the
//! `OU=operator` client certificate and never an `authorization` header: the client is the plain
//! generated `OpenShellClient<Channel>`, with no interceptor that could add metadata.

use std::path::Path;

use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

use super::{ClientConfig, ClientError};
use crate::pb::openshell::v1::open_shell_client::OpenShellClient;

/// The largest gateway answer accepted.
const MAX_DECODING: usize = 4 << 20;

/// A lazily connecting client; bad TLS material fails here, naming the file, never its contents.
pub(super) fn connect(cfg: &ClientConfig) -> Result<OpenShellClient<Channel>, ClientError> {
    // A workspace build compiles both rustls back ends; the gateway client uses aws-lc-rs. An
    // earlier install is kept.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca = read(&cfg.ca_cert)?;
    let cert = read(&cfg.client_cert)?;
    let key = zeroize::Zeroizing::new(read(&cfg.client_key)?);
    let endpoint = Endpoint::from_shared(cfg.endpoint.clone()).map_err(|_| ClientError::Tls {
        detail: "openshell.endpoint: not a valid URI".to_owned(),
    })?;
    let ca_only = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(&ca));
    endpoint
        .clone()
        .tls_config(ca_only)
        .map_err(|_| invalid(&[&cfg.ca_cert]))?;
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .identity(Identity::from_pem(cert, key.as_slice()))
        .domain_name(cfg.tls_server_name.clone());
    let channel = endpoint
        .tls_config(tls)
        .map_err(|_| invalid(&[&cfg.client_cert, &cfg.client_key]))?
        .connect_timeout(cfg.connect_timeout)
        .http2_keep_alive_interval(cfg.keepalive_interval)
        .keep_alive_timeout(cfg.keepalive_timeout)
        .keep_alive_while_idle(true)
        .connect_lazy();
    Ok(OpenShellClient::new(channel).max_decoding_message_size(MAX_DECODING))
}

/// The file's bytes; it must at least hold a PEM block.
fn read(path: &Path) -> Result<Vec<u8>, ClientError> {
    let bytes = std::fs::read(path).map_err(|e| ClientError::Tls {
        detail: format!("{}: {:?}", path.display(), e.kind()),
    })?;
    let pem = |marker: &[u8]| bytes.windows(marker.len()).any(|w| w == marker);
    if pem(b"-----BEGIN ") && pem(b"-----END ") {
        Ok(bytes)
    } else {
        Err(invalid(&[path]))
    }
}

fn invalid(paths: &[&Path]) -> ClientError {
    let names: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();
    ClientError::Tls {
        detail: format!(
            "{}: not valid PEM certificate or key material",
            names.join(", ")
        ),
    }
}

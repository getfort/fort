//! The fake model server's TLS material: a CA, and a leaf for the hosts it answers as, signed by
//! it. The CA is made fresh, or is one the caller supplies (the e2e suite supplies the CA it made
//! for the run, whose certificate is in the run's derived supervisor image, so the sandbox proxy
//! trusts the fake).

use std::sync::Arc;

use tokio_rustls::rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject as _,
};
use tokio_rustls::rustls::{ServerConfig, crypto};

use crate::model_server::FakeServerError;

/// What the server needs to listen and what a client needs to trust it.
pub(crate) struct Material {
    pub(crate) ca_der: Vec<u8>,
    pub(crate) ca_pem: String,
    pub(crate) tls: ServerConfig,
}

fn tls_err(e: impl std::fmt::Display) -> FakeServerError {
    FakeServerError::Tls(e.to_string())
}

/// A leaf for `names`, signed by a fresh CA, or by `existing` (its certificate and private key,
/// both PEM).
pub(crate) fn build(
    names: Vec<String>,
    existing: Option<(&str, &str)>,
) -> Result<Material, FakeServerError> {
    let leaf_key = rcgen::KeyPair::generate().map_err(tls_err)?;
    let params = rcgen::CertificateParams::new(names).map_err(tls_err)?;
    let (leaf, ca_der, ca_pem) = match existing {
        None => {
            let ca_key = rcgen::KeyPair::generate().map_err(tls_err)?;
            let mut ca_params =
                rcgen::CertificateParams::new(Vec::<String>::new()).map_err(tls_err)?;
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).map_err(tls_err)?;
            let leaf = params.signed_by(&leaf_key, &ca).map_err(tls_err)?;
            (leaf, ca.der().to_vec(), ca.pem())
        }
        Some((cert_pem, key_pem)) => {
            let key = rcgen::KeyPair::from_pem(key_pem).map_err(tls_err)?;
            let issuer = rcgen::Issuer::from_ca_cert_pem(cert_pem, key).map_err(tls_err)?;
            let leaf = params.signed_by(&leaf_key, &issuer).map_err(tls_err)?;
            let der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(tls_err)?;
            (leaf, der.to_vec(), cert_pem.to_owned())
        }
    };
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let chain = vec![leaf.der().clone(), CertificateDer::from(ca_der.clone())];
    let mut tls =
        ServerConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(tls_err)?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(tls_err)?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Material {
        ca_der,
        ca_pem,
        tls,
    })
}

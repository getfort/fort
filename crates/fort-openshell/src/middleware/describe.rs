//! `Describe` (design/02 §2.1, ENF-020): the manifest the gateway registers, and the checks on
//! the gateway's own metadata.

use fort_config::gate::GateConfig;
use tonic::Status;

use crate::pb::openshell::extension::v1::{PeerMetadata, ProtocolVersion};
use crate::pb::openshell::middleware::v1::{
    MiddlewareBinding, MiddlewareManifest, SupervisorMiddlewareOperation, SupervisorMiddlewarePhase,
};

/// The capability both sides must support.
pub(crate) const CONTRACT: &str = "openshell.supervisor-middleware.contract";

/// The middleware protocol major version Fort speaks.
const MAJOR: u32 = 1;

/// The gateway's metadata, checked in §2.1's order; each failure is `FAILED_PRECONDITION`.
pub(crate) fn check_gateway(gateway: Option<&PeerMetadata>) -> Result<(), Status> {
    let refuse = |m: String| Err(Status::failed_precondition(m));
    let Some(g) = gateway else {
        return refuse("gateway metadata missing".into());
    };
    let (major, minor) = g
        .protocol_version
        .as_ref()
        .map_or((0, 0), |v| (v.major, v.minor));
    if major != MAJOR {
        return refuse(format!("unsupported middleware protocol {major}.{minor}"));
    }
    if !g.supported_capabilities.iter().any(|c| c == CONTRACT) {
        return refuse(format!("gateway lacks capability {CONTRACT}"));
    }
    if let Some(c) = g
        .required_capabilities
        .iter()
        .find(|c| c.as_str() != CONTRACT)
    {
        return refuse(format!("gateway requires unsupported capability {c}"));
    }
    Ok(())
}

/// The manifest: one `HTTP_REQUEST/PRE_CREDENTIALS` binding, protocol 1.0 and the contract
/// capability, supported and required.
pub(crate) fn manifest(cfg: &GateConfig) -> MiddlewareManifest {
    MiddlewareManifest {
        name: cfg.registration_name.clone(),
        service_version: String::new(),
        bindings: vec![MiddlewareBinding {
            operation: SupervisorMiddlewareOperation::HttpRequest.into(),
            phase: SupervisorMiddlewarePhase::PreCredentials.into(),
            max_payload_bytes: cfg.max_payload_bytes,
            request_timeout: None,
        }],
        expected_audience: cfg.jwt.audience.clone(),
        extension: Some(PeerMetadata {
            protocol_version: Some(ProtocolVersion {
                major: MAJOR,
                minor: 0,
            }),
            implementation_name: "fort/mcp-gate".into(),
            implementation_version: env!("CARGO_PKG_VERSION").into(),
            supported_capabilities: vec![CONTRACT.into()],
            required_capabilities: vec![CONTRACT.into()],
        }),
    }
}

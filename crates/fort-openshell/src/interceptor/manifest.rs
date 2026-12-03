//! `Describe` (design/07 §2.3, ICP-007): each socket's exact manifest, and the checks on the
//! gateway's own metadata (I28).

use tonic::Status;

use super::routes::{binding_id, methods, route_of};
use super::{InstanceRole, InterceptorConfig};
use crate::pb::openshell::extension::v1::{PeerMetadata, ProtocolVersion};
use crate::pb::openshell::gateway_interceptor::v1::{
    GatewayInterceptorPhase, InterceptorBinding, InterceptorManifest, InterceptorSelector,
};

/// The capability both sides must support.
pub(crate) const CONTRACT: &str = "openshell.gateway-interceptor.contract";

/// The interceptor protocol major version Fort speaks.
const MAJOR: u32 = 1;

/// The gateway's metadata; each failure is `FAILED_PRECONDITION`, and the gateway then refuses
/// to start.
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
        return refuse(format!("unsupported interceptor protocol {major}.{minor}"));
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

/// The manifest of `role`: one binding per bound method, protocol 1.0 and the contract.
pub(crate) fn manifest(role: InstanceRole, cfg: &InterceptorConfig) -> InterceptorManifest {
    let (failure, phase, profiles) = match role {
        InstanceRole::Validate => ("fail_closed", GatewayInterceptorPhase::Validate, true),
        InstanceRole::Audit => ("fail_open", GatewayInterceptorPhase::PostCommit, false),
    };
    InterceptorManifest {
        name: role.instance_name(cfg).to_owned(),
        bindings: methods(role)
            .iter()
            .map(|m| InterceptorBinding {
                id: binding_id(role, m),
                selector: Some(InterceptorSelector {
                    rpc: route_of(m),
                    service: String::new(),
                    method: String::new(),
                }),
                phases: vec![phase.into()],
                failure_policy: failure.to_owned(),
            })
            .collect(),
        failure_policy: failure.to_owned(),
        provider_profiles: profiles,
        expected_audience: role.audience(cfg),
        extension: Some(PeerMetadata {
            protocol_version: Some(ProtocolVersion {
                major: MAJOR,
                minor: 0,
            }),
            implementation_name: "fort/interceptor".into(),
            implementation_version: env!("CARGO_PKG_VERSION").into(),
            supported_capabilities: vec![CONTRACT.into()],
            required_capabilities: vec![CONTRACT.into()],
        }),
    }
}

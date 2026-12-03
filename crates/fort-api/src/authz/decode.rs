//! Request decoding with `prost-reflect` (design/06 §2.6): the scope field of the first message,
//! whether a path streams, and the filter fingerprint of a list request (pagination).

use std::sync::LazyLock;

use prost::Message as _;
use prost_reflect::{DescriptorPool, DynamicMessage, MessageDescriptor, Value};
use sha2::{Digest, Sha256};

use crate::error::ApiError;

/// The `fort.v1` descriptors `build.rs` writes to `OUT_DIR` (generated build output, not a
/// repository file), embedded with tonic's macro for exactly that.
static POOL: LazyLock<Option<DescriptorPool>> = LazyLock::new(|| {
    DescriptorPool::decode(&tonic::include_file_descriptor_set!("fort_v1_descriptor")[..]).ok()
});

/// The descriptor pool; a pool that does not decode is a build defect and fails closed.
pub fn pool() -> Result<&'static DescriptorPool, ApiError> {
    POOL.as_ref().ok_or(ApiError::Internal)
}

fn descriptor(request_type: &str) -> Result<MessageDescriptor, ApiError> {
    pool()?
        .get_message_by_name(request_type)
        .ok_or(ApiError::Internal)
}

/// Decodes one request message; bytes that are not a `request_type` are a validation error.
pub fn message(request_type: &str, bytes: &[u8]) -> Result<DynamicMessage, ApiError> {
    DynamicMessage::decode(descriptor(request_type)?, bytes)
        .map_err(|_| ApiError::invalid("", "the request message does not decode"))
}

/// The string at `dotted` (`agent_id`, `header.project`) in `msg`; unset is `""`. A path that
/// is not a string field is a build defect (RBAC-003 checks it) and fails closed.
pub fn field(msg: &DynamicMessage, dotted: &str) -> Result<String, ApiError> {
    let mut parts = dotted.split('.').peekable();
    let mut current = msg.clone();
    while let Some(name) = parts.next() {
        let value = current.get_field_by_name(name).ok_or(ApiError::Internal)?;
        match (value.as_ref(), parts.peek()) {
            (Value::String(s), None) => return Ok(s.clone()),
            (Value::Message(m), Some(_)) => current = m.clone(),
            _ => return Err(ApiError::Internal),
        }
    }
    Err(ApiError::Internal)
}

/// Whether `path` (`/fort.v1.AgentService/WatchAgents`) streams either way; unknown → false.
pub fn is_streaming(path: &str) -> bool {
    let Some((service, method)) = path.trim_start_matches('/').split_once('/') else {
        return false;
    };
    pool()
        .ok()
        .and_then(|p| p.get_service_by_name(service))
        .and_then(|s| s.methods().find(|m| m.name() == method))
        .is_some_and(|m| m.is_server_streaming() || m.is_client_streaming())
}

/// The first 16 bytes of the sha256 of `bytes` decoded as `request_type` with `page_size` and
/// `page_token` cleared: the same filter gives the same fingerprint (design/06 §2.1).
pub fn fingerprint(request_type: &str, bytes: &[u8]) -> Result<[u8; 16], ApiError> {
    let mut msg = message(request_type, bytes)?;
    msg.clear_field_by_name("page_size");
    msg.clear_field_by_name("page_token");
    let digest = Sha256::digest(msg.encode_to_vec());
    let mut out = [0u8; 16];
    out.copy_from_slice(digest.get(..16).ok_or(ApiError::Internal)?);
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use fort_proto::v1::{GetAgentRequest, ListAgentsRequest};

    use super::*;

    #[test]
    fn fields_streaming_and_fingerprints() {
        let req = GetAgentRequest {
            agent_id: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".into(),
        };
        let msg = message("fort.v1.GetAgentRequest", &req.encode_to_vec()).unwrap();
        assert_eq!(field(&msg, "agent_id").unwrap(), req.agent_id);
        assert_eq!(field(&msg, "nope"), Err(ApiError::Internal));
        assert!(matches!(
            message("fort.v1.GetAgentRequest", &[0xff, 0xff]),
            Err(ApiError::Validation(_))
        ));
        assert!(is_streaming("/fort.v1.AgentService/WatchAgents"));
        assert!(!is_streaming("/fort.v1.AgentService/GetAgent"));
        assert!(!is_streaming("/fort.v1.Nope/Nope"));
        let page = |size: i32, token: &str| ListAgentsRequest {
            page_size: size,
            page_token: token.into(),
            ..ListAgentsRequest::default()
        };
        let fp = |r: &ListAgentsRequest| {
            fingerprint("fort.v1.ListAgentsRequest", &r.encode_to_vec()).unwrap()
        };
        assert_eq!(fp(&page(10, "a")), fp(&page(500, "")));
    }
}

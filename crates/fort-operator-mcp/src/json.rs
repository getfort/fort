//! The proto3 JSON mapping of a `fort.v1` message (camelCase, default values left out), as
//! fort-cli's `output::json_value` gives it: `explain_agent`'s `card` is that JSON (R77).

use std::sync::LazyLock;

use prost_reflect::{DescriptorPool, DynamicMessage};
use serde_json::Value;

use crate::errors::ToolError;

/// The `fort.v1` descriptors `build.rs` writes to `OUT_DIR`.
static POOL: LazyLock<Option<DescriptorPool>> = LazyLock::new(|| {
    DescriptorPool::decode(&tonic::include_file_descriptor_set!("fort_v1_descriptor")[..]).ok()
});

/// `msg`'s proto3 JSON. The generated messages do not implement `prost::Name`, so the caller
/// passes the message's full name (`fort.v1.AgentCard`).
pub(crate) fn to_json(msg: &impl prost::Message, full_name: &str) -> Result<Value, ToolError> {
    let fail = || ToolError::internal("the card cannot be written as JSON");
    let desc = POOL
        .as_ref()
        .and_then(|p| p.get_message_by_name(full_name))
        .ok_or_else(fail)?;
    let dynamic =
        DynamicMessage::decode(desc, msg.encode_to_vec().as_slice()).map_err(|_| fail())?;
    serde_json::to_value(&dynamic).map_err(|_| fail())
}

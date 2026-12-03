//! The non-`tools/call` method rules and the transport rules (ENF-006; design/02 §4.3). The
//! compiler puts the five default methods (`initialize`, `notifications/initialized`,
//! `notifications/cancelled`, `tools/list`, `ping`) in every server's list (R16); anything else
//! is allowed only if the server's policy lists it.

use fort_core::reason::{ReasonCode, codes};

use crate::state::ServerBinding;

/// A transport-level MCP operation (design/02 §4.3 classification).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransportOp {
    /// The GET receive stream.
    ReceiveStream,
    /// DELETE of the session (never reaches the gate at v0.1.5, but classified).
    SessionDelete,
    /// A JSON-RPC response from the client.
    ClientResponse,
}

/// A request or notification other than `tools/call`: allowed only if the server lists it,
/// else `arc_deny_method_not_allowed`. `tools/call` is the engine's (Cedar), never a method
/// verdict, so it reaching here is an invariant failure (`arc_fail_internal`).
pub(crate) fn method_verdict(b: &ServerBinding, method: &str) -> Result<(), ReasonCode> {
    if method == "tools/call" {
        return Err(codes::FAIL_INTERNAL);
    }
    if b.methods.contains(method) {
        Ok(())
    } else {
        Err(codes::DENY_METHOD_NOT_ALLOWED)
    }
}

/// A transport operation: allowed unless the server's rules turn it off
/// (`arc_deny_transport_not_allowed`).
pub(crate) fn transport_verdict(b: &ServerBinding, op: TransportOp) -> Result<(), ReasonCode> {
    let t = &b.transport;
    let allowed = match op {
        TransportOp::ReceiveStream => t.allow_receive_stream,
        TransportOp::SessionDelete => t.allow_session_delete,
        TransportOp::ClientResponse => t.allow_client_responses,
    };
    if allowed {
        Ok(())
    } else {
        Err(codes::DENY_TRANSPORT_NOT_ALLOWED)
    }
}

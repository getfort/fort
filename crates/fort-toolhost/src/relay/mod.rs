//! The relay (design/10 §2.5, §3.7, §3.8, §4): the listener on `<docker0>:7450` and the request
//! algorithm that forwards a tool call only after the gate's attestation and every relay check
//! passed. The error vocabulary below is frozen.

mod admit;
mod body;
mod cuts;
mod deny;
mod forward;
mod grants;
mod handler;
mod headers;
mod ledger;
mod marks;
mod replay;
mod route;
mod server;
mod session;
#[cfg(test)]
mod tests;

pub use grants::{ActiveIr, ProbeGrants};
pub use handler::Counters;
pub use headers::{Added, upstream_headers};
pub use route::{Route, route};
pub use server::{
    HostAddrs, RelayBind, RelayDeps, RelayServer, RelayState, RelayStatus, SystemAddrs,
};

/// The relay's port on the docker0 address.
pub const RELAY_PORT: u16 = 7450;

/// Every relay-generated error. The body is always `{"error":"<code>","relay":"fort"}`, with no
/// detail (design/10 §2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RelayError {
    /// Malformed headers, duplicate attestation headers.
    BadRequest,
    /// No attestation header.
    AttestMissing,
    /// The attestation does not verify.
    AttestInvalid,
    /// The attestation is older than its window.
    AttestStale,
    /// The decision id was already used (TLH-006).
    AttestReplay,
    /// The peer is not the docker0 address.
    PeerRejected,
    /// The attested sandbox is unknown.
    UnknownSandbox,
    /// The agent is stopped.
    AgentStopped,
    /// The agent may not use this tool server.
    ToolNotGranted,
    /// The MCP session belongs to another sandbox.
    SessionMismatch,
    /// No such route.
    UnknownRoute,
    /// `/agents/{agent_id}/mcp`, reserved.
    RouteReserved,
    /// Method not allowed on the route.
    MethodNotAllowed,
    /// Body above the limit.
    BodyTooLarge,
    /// Connect refused or reset by the tool container.
    ToolUnreachable,
    /// The tool server is not healthy yet.
    ToolNotReady,
    /// Too many calls in flight.
    Busy,
    /// The ledger cannot take the record.
    LedgerBackpressure,
    /// No response headers in time.
    ToolTimeout,
}

impl RelayError {
    /// The `error` code of the body.
    pub const fn code(self) -> &'static str {
        match self {
            Self::BadRequest => "relay_bad_request",
            Self::AttestMissing => "relay_attest_missing",
            Self::AttestInvalid => "relay_attest_invalid",
            Self::AttestStale => "relay_attest_stale",
            Self::AttestReplay => "relay_attest_replay",
            Self::PeerRejected => "relay_peer_rejected",
            Self::UnknownSandbox => "relay_unknown_sandbox",
            Self::AgentStopped => "relay_agent_stopped",
            Self::ToolNotGranted => "relay_tool_not_granted",
            Self::SessionMismatch => "relay_session_mismatch",
            Self::UnknownRoute => "relay_unknown_route",
            Self::RouteReserved => "relay_route_reserved",
            Self::MethodNotAllowed => "relay_method_not_allowed",
            Self::BodyTooLarge => "relay_body_too_large",
            Self::ToolUnreachable => "relay_tool_unreachable",
            Self::ToolNotReady => "relay_tool_not_ready",
            Self::Busy => "relay_busy",
            Self::LedgerBackpressure => "relay_ledger_backpressure",
            Self::ToolTimeout => "relay_tool_timeout",
        }
    }

    /// The HTTP status.
    pub const fn http_status(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::AttestMissing | Self::AttestInvalid | Self::AttestStale | Self::AttestReplay => {
                401
            }
            Self::PeerRejected
            | Self::UnknownSandbox
            | Self::AgentStopped
            | Self::ToolNotGranted
            | Self::SessionMismatch => 403,
            Self::UnknownRoute | Self::RouteReserved => 404,
            Self::MethodNotAllowed => 405,
            Self::BodyTooLarge => 413,
            Self::ToolUnreachable => 502,
            Self::ToolNotReady | Self::Busy | Self::LedgerBackpressure => 503,
            Self::ToolTimeout => 504,
        }
    }

    /// The response body: fixed JSON with no detail.
    pub fn body(self) -> String {
        format!("{{\"error\":\"{}\",\"relay\":\"fort\"}}", self.code())
    }
}

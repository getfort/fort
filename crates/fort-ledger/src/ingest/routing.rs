//! Sandbox → stream (design/04 §3.6 "Routing to a stream"). No well-formed record is dropped for
//! lack of routing: anything Fort does not know goes to `gateway` (LED-012).

use fort_core::ids::SandboxId;
use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{OcsfOrigin, Routing};
use fort_core::runtime::{SandboxIndex, SandboxName};

/// Where an OCSF record goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    /// The stream.
    pub(crate) stream: StreamRef,
    /// How the sandbox was attributed.
    pub(crate) routing: Routing,
    /// The record named a sandbox Fort does not know (warn and count).
    pub(crate) unknown: bool,
}

/// An OCSF record's stream: by sandbox id, then by `container.name`, else `gateway`
/// (`unknown_sandbox` when it named an id, `no_sandbox` when it named none). `source` is how
/// the mapper found the id; it is kept when the id routes.
pub(crate) fn route(
    index: &SandboxIndex,
    sandbox: Option<&SandboxId>,
    name: Option<&str>,
    source: Routing,
) -> Route {
    if let Some((agent, _)) = sandbox.and_then(|id| index.get(id)) {
        return Route {
            stream: StreamRef::Agent(agent),
            routing: source,
            unknown: false,
        };
    }
    let by_name = name
        .and_then(|n| SandboxName::new(n).ok())
        .and_then(|n| index.by_name(&n));
    if let Some((agent, _)) = by_name {
        return Route {
            stream: StreamRef::Agent(agent),
            routing: Routing::SandboxName,
            unknown: false,
        };
    }
    let routing = if sandbox.is_some() {
        Routing::UnknownSandbox
    } else {
        Routing::NoSandbox
    };
    Route {
        stream: StreamRef::Gateway,
        routing,
        unknown: sandbox.is_some(),
    }
}

/// A `loss` entry's stream: a gateway-origin loss goes to `gateway`; otherwise a known sandbox's
/// agent stream, else `gateway`. Gaps and rejected records carry no name, so none is tried.
pub(crate) fn route_loss(
    index: &SandboxIndex,
    origin: OcsfOrigin,
    sandbox: Option<&SandboxId>,
) -> StreamRef {
    match (origin, sandbox.and_then(|id| index.get(id))) {
        (OcsfOrigin::Supervisor, Some((agent, _))) => StreamRef::Agent(agent),
        _ => StreamRef::Gateway,
    }
}

#[cfg(test)]
#[path = "routing_tests.rs"]
mod tests;

//! Desired and observed state (design/06 §3.4) and the read-only loaders that fill them.

mod desired;
mod load;
mod observed;

pub use desired::{
    DesiredAgent, DesiredProject, DesiredToolServer, PROBE_LABEL, PROBE_PROJECT, decode_intent,
    is_probe_sandbox, tool_server_references,
};
pub(crate) use load::runtime_current;
pub use load::{Loader, ProviderCache, STOP_POLL, STOP_READ_BUDGET};
pub use observed::{
    AuthExit, ExtensionAuthView, GatewayView, Governance, ObservedAgent, ObservedProject,
    ObservedToolServer, Readiness,
};

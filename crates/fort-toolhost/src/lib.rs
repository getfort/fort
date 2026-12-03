//! Tool-server containers, the tool secret store and the relay that forwards gate-approved
//! calls to tool servers (design/10).
//!
//! Skeleton (M01l). The public surface is frozen here; the bodies land later and every one of
//! them fails closed until then:
//! - [`ToolHost`]: no implementation yet; nothing can start a tool server, so no tool call can
//!   reach one. M12b2a adds the Docker interface, its bollard adapter and the container labels
//!   ([`container`]; `FakeDocker` is in `fort-testkit`); M12b2b adds the `fort-tools` network
//!   ([`network`]), the digest-checked image pull ([`container::image`]) and the hardened
//!   create request ([`container::builder`]) over it. M12b3a adds the lifecycle
//!   ([`lifecycle::DockerToolHost`]) and [`health`]; M12b3b adds rolling replace, restarts,
//!   `CrashLoop` and the one Docker events stream; M12b3c adds adoption ([`ToolHost::adopt`])
//!   and container logs ([`logs`]).
//! - [`ToolSecrets`] and [`Kek`] (M12a1): [`SealedSecrets`] over [`FileKek`]; [`SecretValue`]
//!   never prints, serialises or clones its bytes, and only `container/builder.rs` may call
//!   [`ToolSecrets::reveal`], with a [`RevealKey`] no other crate can make (TLH-014).
//! - [`forbidden`] (M12b1): [`forbidden::build_forbidden`] is the one builder of the forbidden
//!   set (the tools subnet, docker0, every non-loopback listener and the governed backends);
//!   it forbids every address when an input cannot be read.
//! - [`relay`] (M12c): only the error vocabulary of design/10 §2.5.
//!
//! The tool-host data types live in `fort-core::toolhost` (R78) and are re-exported here.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod actor;
mod adopt;
mod checks;
pub mod container;
mod deploy;
mod deploy_inputs;
mod endpoints;
mod events;
pub mod forbidden;
pub mod health;
mod host;
pub mod lifecycle;
pub mod logs;
pub mod network;
mod probe;
pub mod relay;
mod replace;
mod restart;
pub mod secrets;
mod spec;
mod startup;
mod token;

pub use deploy_inputs::ToolhostDeployInputs;
pub use fort_core::toolhost::{
    BackendHost, ForbiddenDestinations, HostOrNet, SecretKind, SecretMeta, SecretName, SpecHash,
    ToolHostErrorKind, ToolServerId, ToolServerName, ToolServerState, ToolServerStatus,
};
pub use health::{HealthProbe, NetProbe};
pub use host::{EndpointLookup, ToolHost, ToolHostError};
pub use lifecycle::{DockerToolHost, ToolHostDeps};
pub use secrets::{
    FileKek, Kek, KekId, KekRotation, RevealKey, Sealed, SealedSecrets, SecretError, SecretRecords,
    SecretValue, ToolSecrets,
};
pub use spec::{ImageDigestRef, McpEndpointOptions, ProbeRun, Resources, ToolServerSpec};

/// `[toolhost]`, `[relay]` and `[secrets]` (design/10 §5), declared in `fort-config`.
pub use fort_config::toolhost::{RelayConfig, SecretsConfig, ToolhostConfig};

#[cfg(test)]
mod lib_tests;

//! Tool-server stream payloads (design/04 §2.3 "Tool-server stream `tools:<id>`"; design/10).
//! Actor System unless noted.

use serde::{Deserialize, Serialize};

use crate::actor::ActorRef;
use crate::ids::{BundleHash, ProjectId};
use crate::ledger_payload::{literal_enum, payload};
use crate::toolhost::{SecretName, SpecHash, ToolHostErrorKind, ToolServerName};

payload! {
    /// `tool_server_deployed`: revision `rev` is healthy and serving (design/10 §3.4).
    ToolServerDeployed {
        rev: u32,
        name: ToolServerName,
        image_digest: String,
        container_id: String,
        spec_hash: SpecHash,
        bundle_hash: BundleHash,
    }
}

payload! {
    /// `tool_server_restarted`.
    ToolServerRestarted {
        rev: u32,
        container_id: String,
        previous_container_id?: String,
        exit_code?: i32,
        restarts: u32,
        cause: ToolRestartCause,
    }
}

literal_enum! {
    /// Why a tool server restarted.
    ToolRestartCause {
        Crash => "crash",
        Operator => "operator",
        SpecChanged => "spec_changed",
        Unhealthy => "unhealthy",
    }
}

payload! {
    /// `tool_server_unhealthy`.
    ToolServerUnhealthy {
        rev: u32,
        container_id: String,
        consecutive_failures: u32,
    }
}

payload! {
    /// `tool_server_failed`.
    ToolServerFailed {
        rev?: u32,
        kind: ToolHostErrorKind,
    }
}

payload! {
    /// `tool_server_stopped`.
    ToolServerStopped {
        container_id: String,
        cause: ToolStopCause,
    }
}

literal_enum! {
    /// Why a tool server stopped.
    ToolStopCause {
        RemovedFromBundle => "removed_from_bundle",
        Operator => "operator",
        StopAll => "stop_all",
        Orphan => "orphan",
    }
}

payload! {
    /// `tool_secret_set` at payload version 2 (actor Principal); the value is never recorded.
    ToolSecretSet {
        project_id: ProjectId,
        name: SecretName,
        version: u32,
        by: ActorRef,
    }
}

payload! {
    /// `tool_secret_set` at payload version 1, before `project_id`: read, never written.
    ToolSecretSetV1 {
        name: SecretName,
        version: u32,
        by: ActorRef,
    }
}

payload! {
    /// `tool_secret_deleted` at payload version 2 (actor Principal).
    ToolSecretDeleted {
        project_id: ProjectId,
        name: SecretName,
        by: ActorRef,
    }
}

payload! {
    /// `tool_secret_deleted` at payload version 1, before `project_id`: read, never written.
    ToolSecretDeletedV1 {
        name: SecretName,
        by: ActorRef,
    }
}

/// Declares a payload at either of its two versions: untagged, so its JSON is exactly the inner
/// payload. Version 2 is tried first; both refuse unknown members, so `project_id` decides which.
macro_rules! two_versions {
    ($(#[$m:meta])* $name:ident { V2($v2:ident), V1($v1:ident) }) => {
        $(#[$m])*
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(untagged)]
        pub enum $name {
            /// Version 2, what every writer builds.
            V2($v2),
            /// Version 1, read from entries written before version 2.
            V1($v1),
        }

        impl $name {
            /// The payload version of this shape.
            pub const fn payload_version(&self) -> u16 {
                match self {
                    Self::V2(_) => 2,
                    Self::V1(_) => 1,
                }
            }
        }

        impl From<$v2> for $name {
            fn from(p: $v2) -> Self {
                Self::V2(p)
            }
        }
    };
}

two_versions! {
    /// A `tool_secret_set` payload (design/04 §2.3; version 2 since SPA-311).
    ToolSecretSetBody { V2(ToolSecretSet), V1(ToolSecretSetV1) }
}

two_versions! {
    /// A `tool_secret_deleted` payload (design/04 §2.3; version 2 since SPA-311).
    ToolSecretDeletedBody { V2(ToolSecretDeleted), V1(ToolSecretDeletedV1) }
}

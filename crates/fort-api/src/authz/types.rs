//! What the layer hands a handler (design/06 §2.6). Handlers read [`CallContext`] from the
//! request extensions; they never construct one.

use std::net::SocketAddr;
use std::sync::Arc;

use fort_core::identity::{AuthzTarget, Caller, ProjectSet};
use tonic::Request;
use ulid::Ulid;

pub use fort_proto::rules::{MethodRule, RulePermission, RuleScope};

use crate::error::ApiError;

/// Where the RPC's permission was checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedScope {
    /// `none` and `authenticated` RPCs: no permission.
    None,
    /// Checked on this target.
    Target(AuthzTarget),
    /// A list RPC: the handler returns only rows in these projects (API-004).
    List(ProjectSet),
    /// The handler authorises per diff with [`crate::authz::DeferredAuthz`] (RBAC-005).
    Deferred,
}

/// How the caller reached the API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// The TLS listener.
    Tcp {
        /// The peer.
        peer: SocketAddr,
    },
    /// The admin socket (AUTH-004).
    AdminSocket {
        /// Peer uid.
        uid: u32,
        /// Peer primary gid.
        gid: u32,
        /// Peer pid.
        pid: u32,
    },
}

/// Inserted into the request extensions by the layer.
#[derive(Clone, Debug)]
pub struct CallContext {
    /// The authenticated caller; `None` only for `none` RPCs.
    pub caller: Option<Arc<Caller>>,
    /// The RPC's rule.
    pub rule: &'static MethodRule,
    /// Where its permission was checked.
    pub scope: ResolvedScope,
    /// Server-assigned trace id (also in logs).
    pub trace_id: Ulid,
    /// How the caller connected.
    pub transport: Transport,
}

/// The call's context; a request that bypassed the layer has none, which fails closed.
pub fn call_context<T>(req: &Request<T>) -> Result<&CallContext, ApiError> {
    req.extensions()
        .get::<CallContext>()
        .ok_or(ApiError::Internal)
}

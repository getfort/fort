//! The single Fort gate entry `network_middlewares["fort"]` (design/02 §2.3, R34, POL-006) and
//! the interceptor's shape check of a policy's middleware entries (ICP-009).

use std::collections::BTreeMap;

use fort_core::control_plane::PolicyShape;
use prost_types::{Struct, Value, value::Kind};

use super::{CompileError, DeployContext};
use crate::pb::openshell::sandbox::v1::{
    MiddlewareEndpointSelector, NetworkMiddlewareConfig, SandboxPolicy,
};

/// The map key of the Fort entry.
pub(crate) const KEY: &str = "fort";

/// The largest integer a protobuf `Struct` number holds exactly.
const MAX_EXACT: u64 = (1 << 53) - 1;

fn text(s: String) -> Value {
    Value {
        kind: Some(Kind::StringValue(s)),
    }
}

/// The Fort entry, keyed `fort`.
pub(crate) fn entry(
    ctx: &DeployContext,
) -> Result<(String, NetworkMiddlewareConfig), CompileError> {
    let generation = u64::from(ctx.generation);
    if generation > MAX_EXACT {
        return Err(CompileError::Limit {
            what: "generation (a Struct number is exact only up to 2^53-1)",
        });
    }
    // Exact: `generation` fits in an f64's 53-bit mantissa (checked above).
    #[allow(clippy::cast_precision_loss)]
    let number = Value {
        kind: Some(Kind::NumberValue(generation as f64)),
    };
    let fields = BTreeMap::from([
        ("agent_id".to_owned(), text(ctx.agent_id.to_string())),
        ("generation".to_owned(), number),
        ("bundle_hash".to_owned(), text(ctx.bundle_hash.to_string())),
        ("kind".to_owned(), text("mcp".to_owned())),
    ]);
    let config = NetworkMiddlewareConfig {
        name: KEY.to_owned(),
        middleware: ctx.host.middleware_name.clone(),
        config: Some(Struct { fields }),
        on_error: "fail_closed".to_owned(),
        endpoints: Some(MiddlewareEndpointSelector {
            include: vec![ctx.host.relay_host.clone()],
            exclude: Vec::new(),
        }),
        order: 0,
    };
    Ok((KEY.to_owned(), config))
}

/// The interceptor's view of `p`'s middleware entries (core `PolicyShape`, ICP-009): anything
/// but exactly `fail_closed` on a Fort entry counts as fail-open.
#[allow(
    dead_code,
    reason = "ICP-009 tests it; the interceptor (M09) reuses it"
)]
pub(crate) fn policy_shape(p: &SandboxPolicy, fort_name: &str) -> PolicyShape {
    let (mut fort, mut other, mut fail_open) = (0u32, 0u32, false);
    for m in p.network_middlewares.values() {
        if m.middleware == fort_name {
            fort = fort.saturating_add(1);
            fail_open |= m.on_error != "fail_closed";
        } else {
            other = other.saturating_add(1);
        }
    }
    PolicyShape {
        fort_middleware_entries: fort,
        other_middleware_entries: other,
        fort_entry_fail_open: fail_open,
    }
}

//! Route, parse and classify the request with `fort-warden-inspect` (design/02 §4.2 step 3,
//! §4.3; ENF-006, ENF-021, R94). Every error is a deny with its §8.2 code (ENF-011). Each item
//! keeps what its record and its grant need: the JSON-RPC id, the grant hash and the call hash
//! (MCP-004).

use fort_core::attest::{JsonRpcIds, RpcId};
use fort_core::gate::EgressRequest;
use fort_core::ledger::Hash32;
use fort_core::ledger::payload::{McpItemKind, McpTransport};
use fort_core::reason::{ReasonCode, codes};
use fort_core::{AgentId, Generation};
use fort_warden_inspect::{
    CanonicalCall, GrantHash, HttpView, JsonRpcId, JsonRpcItem, McpMessage, McpRevision,
    McpRevisionSel, ServerRef, call_hash, canonical_call, grant_hash, parse_mcp,
};
use serde_json::Value;

use crate::methods::TransportOp;
use crate::record::{self, CallDraft, ItemDraft};
use crate::route;
use crate::state::{GateConfig, LoadedBundle, ServerBinding};

/// The methods an MCP client sends before it can call a tool (ENF-024, design/02 §8.4 item 6).
const HANDSHAKE: [&str; 3] = ["initialize", "notifications/initialized", "tools/list"];

/// One thing the request asks of the server (design/02 §4.3 classification).
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Item {
    /// A `tools/call` request: decided by the policy engine.
    Call {
        /// Its JSON-RPC id.
        id: JsonRpcId,
        /// Its canonical form (the server from the request target, never the body, MCP-002).
        canonical: CanonicalCall,
        /// The tool name.
        tool: String,
        /// The arguments, always an object (absent is `{}`, R94).
        arguments: Value,
        /// The grant key's hash for this agent generation (MCP-004).
        grant_hash: GrantHash,
        /// The ledger's call hash.
        call_hash: Hash32,
    },
    /// Any other request (`id` set) or a notification: the server's method list (ENF-006).
    Method {
        /// The method.
        name: String,
        /// The request id; `None` for a notification.
        id: Option<JsonRpcId>,
    },
    /// A transport operation or a client response: the server's transport rules.
    Transport(TransportOp),
}

impl Item {
    /// The item as its record starts: what it is, before any verdict.
    pub(super) fn draft(&self) -> ItemDraft {
        match self {
            Self::Call {
                canonical,
                tool,
                grant_hash,
                call_hash,
                ..
            } => {
                let call = CallDraft {
                    tool: tool.clone(),
                    canonical: canonical.clone(),
                    call_hash: *call_hash,
                    grant_hash: *grant_hash,
                };
                ItemDraft::new(McpItemKind::Call, Some("tools/call"), Some(call))
            }
            Self::Method { name, id: Some(_) } => {
                ItemDraft::new(McpItemKind::Call, Some(name), None)
            }
            Self::Method { name, id: None } => {
                ItemDraft::new(McpItemKind::Notification, Some(name), None)
            }
            Self::Transport(TransportOp::ClientResponse) => {
                ItemDraft::new(McpItemKind::Response, None, None)
            }
            Self::Transport(_) => ItemDraft::new(McpItemKind::Transport, None, None),
        }
    }
}

/// What step 3 found.
pub(super) struct Inspected<'b> {
    /// The server the target path names, bound to the agent in the bundle.
    pub(super) server: &'b ServerBinding,
    /// The same server as the canonical call records it.
    pub(super) server_ref: ServerRef,
    /// The items, in request order (one or more).
    pub(super) items: Vec<Item>,
    /// The selected revision; `None` for an `initialize` before one is negotiated.
    pub(super) revision: Option<McpRevision>,
    /// A JSON-RPC batch.
    pub(super) batch: bool,
    /// How the request reached the gate.
    pub(super) transport: McpTransport,
}

impl Inspected<'_> {
    /// The canonical calls, in item order (the signals' and the limiter's view).
    pub(super) fn calls(&self) -> Vec<CanonicalCall> {
        self.items
            .iter()
            .filter_map(|i| match i {
                Item::Call { canonical, .. } => Some(canonical.clone()),
                _ => None,
            })
            .collect()
    }
}

impl crate::record::Draft {
    /// What step 3 found, into the record: the items before any verdict, the revision, whether a
    /// batch and how the request came.
    pub(super) fn inspected(&mut self, seen: &Inspected<'_>) {
        self.items = seen.items.iter().map(Item::draft).collect();
        (self.revision, self.batch) = (seen.revision, seen.batch);
        self.transport = seen.transport;
    }
}

/// The agent generation a request's grant hashes are computed for.
#[derive(Clone, Copy)]
pub(super) struct Caller {
    pub(super) agent: AgentId,
    pub(super) generation: Generation,
}

/// Step 3: the target must be the relay and name a server bound to the agent in `bundle`; the
/// request must parse under the configured limits; then each message becomes an [`Item`].
pub(super) fn items<'b>(
    cfg: &GateConfig,
    bundle: &'b LoadedBundle,
    who: Caller,
    r: &EgressRequest,
) -> Result<Inspected<'b>, ReasonCode> {
    route::check_target(cfg, &r.target)?;
    let server = route::server(bundle, who.agent, &r.target.path)?;
    let server_ref = record::server_ref(&r.target);
    let message = parse(cfg, r)?;
    let one = |i| classify(&server_ref, who, i);
    let (items, revision, batch, transport) = match message {
        McpMessage::ReceiveStream { revision } => {
            let op = Item::Transport(TransportOp::ReceiveStream);
            (vec![op], Some(revision), false, McpTransport::GetStream)
        }
        McpMessage::SessionDelete { revision } => {
            let op = Item::Transport(TransportOp::SessionDelete);
            (vec![op], Some(revision), false, McpTransport::DeleteSession)
        }
        McpMessage::Single { revision, item } => {
            let revision = match revision {
                McpRevisionSel::Initialization => None,
                McpRevisionSel::Selected(v) => Some(v),
            };
            (vec![one(item)?], revision, false, McpTransport::Post)
        }
        McpMessage::Batch { revision, items } => {
            let items = items.into_iter().map(one).collect::<Result<_, _>>()?;
            (items, Some(revision), true, McpTransport::Post)
        }
    };
    Ok(Inspected {
        server,
        server_ref,
        items,
        revision,
        batch,
        transport,
    })
}

fn parse(cfg: &GateConfig, r: &EgressRequest) -> Result<McpMessage, ReasonCode> {
    let view = HttpView {
        method: r.target.method.as_str(),
        headers: &r.headers,
        body: &r.body,
    };
    parse_mcp(&view, &cfg.limits).map_err(|e| e.reason_code())
}

/// The request ids of a handshake-only body, for a deny stamp (ENF-024; design/02 §7.1, §8.4
/// item 6): `Some` only when it parses under the same limits, holds at least one JSON-RPC item
/// and every item is `initialize`, `notifications/initialized` or `tools/list`. The ids are in
/// body order (`One` for a single request, `Batch` for a batch), `Null` when every item is a
/// notification.
pub(super) fn handshake_items(cfg: &GateConfig, r: &EgressRequest) -> Option<JsonRpcIds> {
    let (items, batch) = match parse(cfg, r).ok()? {
        McpMessage::Single { item, .. } => (vec![item], false),
        McpMessage::Batch { items, .. } => (items, true),
        McpMessage::ReceiveStream { .. } | McpMessage::SessionDelete { .. } => return None,
    };
    let mut ids = Vec::new();
    for item in &items {
        match item {
            JsonRpcItem::Request { id, method, .. } if HANDSHAKE.contains(&method.as_str()) => {
                ids.push(rpc_id(id));
            }
            JsonRpcItem::Notification { method, .. } if HANDSHAKE.contains(&method.as_str()) => {}
            _ => return None,
        }
    }
    if items.is_empty() {
        return None;
    }
    if ids.is_empty() {
        Some(JsonRpcIds::Null)
    } else if batch {
        Some(JsonRpcIds::Batch(ids))
    } else {
        ids.pop().map(JsonRpcIds::One)
    }
}

fn rpc_id(id: &JsonRpcId) -> RpcId {
    match id {
        JsonRpcId::Int(n) => RpcId::Int(*n),
        JsonRpcId::Str(s) => RpcId::Str(s.clone()),
    }
}

/// One JSON-RPC message as an item. A `tools/call` without a parsed call reaches the method
/// rules, which refuse it (`arc_fail_internal`).
fn classify(server: &ServerRef, who: Caller, item: JsonRpcItem) -> Result<Item, ReasonCode> {
    match item {
        JsonRpcItem::Request {
            id,
            method,
            call: Some(call),
            ..
        } if method == "tools/call" => {
            let canonical = canonical_call(server, &call).map_err(|e| e.reason_code())?;
            let arguments = arguments(&canonical)?;
            Ok(Item::Call {
                id,
                grant_hash: grant_hash(&who.agent, who.generation, &canonical),
                call_hash: call_hash(&canonical),
                canonical,
                tool: call.name,
                arguments,
            })
        }
        JsonRpcItem::Request { id, method, .. } => Ok(Item::Method {
            name: method,
            id: Some(id),
        }),
        JsonRpcItem::Notification { method, .. } => Ok(Item::Method {
            name: method,
            id: None,
        }),
        JsonRpcItem::Response { .. } => Ok(Item::Transport(TransportOp::ClientResponse)),
    }
}

/// The canonical call's `arguments`, read back as the engine's value: always an object.
fn arguments(c: &CanonicalCall) -> Result<Value, ReasonCode> {
    let mut v: Value = serde_json::from_slice(c.as_bytes()).map_err(|_| codes::FAIL_INTERNAL)?;
    match v.get_mut("arguments").map(Value::take) {
        Some(object @ Value::Object(_)) => Ok(object),
        _ => Err(codes::FAIL_INTERNAL),
    }
}

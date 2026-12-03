//! The composition seams (build-plan M01l): one `wiring/<component>.rs` per component, each
//! with `pub(crate) fn spawn(deps: &Deps, tasks: &TaskTracker) -> Result<(), WiringError>`,
//! so each later card owns one file.

use std::fmt;
use std::sync::Arc;

use fort_config::DaemonConfig;
use fort_reconciler::ReconcilerDeps;
use fort_store::repos::ProbeRepo;

pub(crate) mod api;
pub(crate) mod approvals;
pub(crate) mod console;
pub(crate) mod disk;
pub(crate) mod gate;
pub(crate) mod heads;
pub(crate) mod identity_health;
pub(crate) mod interceptor;
pub(crate) mod jwks;
pub(crate) mod ledger;
pub(crate) mod local;
pub(crate) mod local_admin;
pub(crate) mod local_confirm;
pub(crate) mod maintenance;
pub(crate) mod otlp;
pub(crate) mod pending;
pub(crate) mod probe;
pub(crate) mod project_set;
pub(crate) mod provider_hosts;
pub(crate) mod providers;
pub(crate) mod reconciler;
pub(crate) mod relay;
pub(crate) mod slack;
pub(crate) mod slack_stop;
pub(crate) mod store;
pub(crate) mod tool_adopt;
pub(crate) mod toolhost;

/// Everything the components are built from; assembled by `startup.rs` (M08i) after the
/// stores, the ledger and the active bundle are loaded (design/06 §3.2 steps 5–9). The cards
/// that wire a component add what it needs.
#[derive(Clone)]
pub(crate) struct Deps {
    /// `fortd.toml`.
    #[allow(dead_code)] // read by each component's wiring, from M04a on
    pub(crate) config: Arc<DaemonConfig>,
    /// The reconciler's collaborators (also used by the start-up probe cleanup).
    pub(crate) reconciler: ReconcilerDeps,
    /// Rows of the reserved project `fort-probe`.
    pub(crate) probes: Arc<dyn ProbeRepo>,
    /// The maintenance task's stores; `None` until M08i opens them.
    pub(crate) maintenance: Option<maintenance::MaintenanceDeps>,
    /// The interceptor guard's collaborators (the write intents it shares with the runtime
    /// adapter, the ledger and stores); `None` until M08i composes them.
    pub(crate) interceptor: Option<interceptor::InterceptorWiring>,
    /// The relay's collaborators; `None` until M08i composes them.
    pub(crate) relay: Option<relay::RelayWiring>,
    /// The OTLP receiver's collaborators (the writer, `ledger.db`, the sandbox index); `None`
    /// until M08i composes them.
    pub(crate) otlp: Option<otlp::OtlpWiring>,
    /// Slack's collaborators (M14a); `None` until M08i composes them.
    pub(crate) slack: Option<slack::SlackWiring>,
    /// The console's collaborators (M22b); `None` until M08i composes them, and then an enabled
    /// console reports itself unwired and opens no port.
    pub(crate) console: Option<console::ConsoleWiring>,
    /// The provider-profile catalogue (M10c), from [`providers::ProviderWiring::build`]; `None`
    /// until M08i composes it.
    pub(crate) providers: Option<providers::ProviderWiring>,
}

/// A component could not be wired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WiringError {
    /// Its wiring is not written yet.
    NotImplemented {
        /// The component.
        component: &'static str,
    },
    /// Its key material is unusable: exit 78, so systemd does not restart-loop (OPS-018).
    Key {
        /// The component.
        component: &'static str,
        /// Why, naming the path, never the key.
        reason: String,
    },
    /// A host setup it needs is wrong (a directory's owner, group or mode): exit 78 too, since a
    /// restart cannot fix it (OPS-018).
    Setup {
        /// The component.
        component: &'static str,
        /// Why, naming the path and the rule, never anything read from it.
        reason: String,
    },
    /// Its wiring ran and failed (e.g. a missing key file); fortd does not start.
    Failed {
        /// The component.
        component: &'static str,
        /// Why.
        reason: String,
    },
}

impl fmt::Display for WiringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotImplemented { component } => write!(f, "{component}: not implemented"),
            Self::Key { component, reason }
            | Self::Setup { component, reason }
            | Self::Failed { component, reason } => {
                write!(f, "{component}: {reason}")
            }
        }
    }
}

/// The serve barrier (design/06 §3.2): a serve future awaits it before it accepts anything.
/// `true` once every bind has succeeded and start-up reached READY; `false` when the sender is
/// dropped because start-up failed, and then nothing serves.
pub(crate) async fn released(mut barrier: tokio::sync::watch::Receiver<bool>) -> bool {
    loop {
        if *barrier.borrow_and_update() {
            return true;
        }
        if barrier.changed().await.is_err() {
            return false;
        }
    }
}

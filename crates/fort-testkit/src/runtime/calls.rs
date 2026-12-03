//! The call log: which [`Runtime`](fort_core::runtime::Runtime) methods ran, on what, when.

use fort_core::runtime::OpId;
use fort_core::time::TimestampMs;

/// One method of [`Runtime`](fort_core::runtime::Runtime).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(
    missing_docs,
    reason = "each variant is the trait method of the same name"
)]
pub enum RuntimeMethod {
    Info,
    GlobalPolicyActive,
    EnsureProject,
    DeleteProject,
    CreateAgent,
    GetAgent,
    UpdatePolicy,
    PolicyStatus,
    Stop,
    Start,
    Delete,
    RegisterProvider,
    RotateProvider,
    DeleteProvider,
    ProviderLabels,
    ProviderStatus,
    Watch,
    Adopt,
}

impl RuntimeMethod {
    /// True for the methods that change the runtime (they carry an [`OpId`]).
    pub const fn is_write(self) -> bool {
        matches!(
            self,
            Self::EnsureProject
                | Self::DeleteProject
                | Self::CreateAgent
                | Self::UpdatePolicy
                | Self::Stop
                | Self::Start
                | Self::Delete
                | Self::RegisterProvider
                | Self::RotateProvider
                | Self::DeleteProvider
        )
    }
}

/// One recorded call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// The method.
    pub method: RuntimeMethod,
    /// `workspace/sandbox`, a workspace, or `workspace/provider`; empty for `info` and `adopt`.
    pub target: String,
    /// The write's op id.
    pub op: Option<OpId>,
    /// The clock's time at the call.
    pub at: TimestampMs,
}

/// Every call so far, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallLog(pub Vec<Call>);

impl CallLog {
    /// Only the writes (`calls().writes()`, design/06 V13).
    pub fn writes(&self) -> Vec<Call> {
        self.0
            .iter()
            .filter(|c| c.method.is_write())
            .cloned()
            .collect()
    }

    /// The methods called, in order.
    pub fn methods(&self) -> Vec<RuntimeMethod> {
        self.0.iter().map(|c| c.method).collect()
    }
}

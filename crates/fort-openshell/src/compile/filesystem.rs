//! The fixed v0 filesystem, Landlock and process parts of the policy (design/06 §3.12.3,
//! RTM-012): exactly OpenShell's proxy baseline paths, no workdir, no extra writable path, and
//! the image's own user (OpenShell refuses root, M0 L-G7).

use fort_core::runtime::LandlockCompatibility;

use crate::pb::openshell::sandbox::v1::{FilesystemPolicy, LandlockPolicy, ProcessPolicy};

/// OpenShell's read-only baseline (`crates/openshell-supervisor/src/lib.rs:1651-1667`), sorted.
pub(crate) const BASELINE_READ_ONLY: [&str; 7] = [
    "/app",
    "/dev/urandom",
    "/etc",
    "/lib",
    "/proc",
    "/usr",
    "/var/log",
];

/// OpenShell's read-write baseline, sorted.
pub(crate) const BASELINE_READ_WRITE: [&str; 2] = ["/dev/null", "/tmp"];

pub(crate) fn filesystem() -> FilesystemPolicy {
    FilesystemPolicy {
        include_workdir: false,
        read_only: BASELINE_READ_ONLY.map(str::to_owned).to_vec(),
        read_write: BASELINE_READ_WRITE.map(str::to_owned).to_vec(),
    }
}

pub(crate) fn landlock(c: LandlockCompatibility) -> LandlockPolicy {
    let compatibility = match c {
        LandlockCompatibility::HardRequirement => "hard_requirement",
        LandlockCompatibility::BestEffort => "best_effort",
    };
    LandlockPolicy {
        compatibility: compatibility.to_owned(),
    }
}

/// Empty: the image's `USER` applies.
pub(crate) fn process() -> ProcessPolicy {
    ProcessPolicy::default()
}

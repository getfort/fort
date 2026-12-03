//! S02: the host name `fort up` puts in the Fort CA's name and the API leaf's names.
//!
//! It comes from `/etc/hostname`. A host without that file, or with an empty one, has only the
//! kernel's name (Google Compute Engine's stock Ubuntu 24.04 image boots that way), so `up`
//! falls back to `/proc/sys/kernel/hostname` and says which one it used. A name from neither
//! refuses before anything changes.

use super::super::sys::Sys;
use super::UpError;

/// The longest host name DNS allows.
const MAX_LEN: usize = 253;

/// Where the name came from; it is printed with the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostnameSource {
    /// `/etc/hostname`.
    Etc,
    /// `/etc/hostname` does not exist, so the kernel's name.
    KernelMissing,
    /// `/etc/hostname` holds nothing, so the kernel's name.
    KernelEmpty,
}

impl HostnameSource {
    /// The words S02 prints after the name.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Etc => "/etc/hostname",
            Self::KernelMissing => "kernel; /etc/hostname is missing",
            Self::KernelEmpty => "kernel; /etc/hostname is empty",
        }
    }
}

/// The host name and where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hostname {
    pub(crate) name: String,
    pub(crate) source: HostnameSource,
}

const ETC: &str = "/etc/hostname";
const KERNEL: &str = "/proc/sys/kernel/hostname";

/// `/etc/hostname`; when it is missing or empty, the kernel's name.
///
/// A file with a name that cannot be one (spaces, non-ASCII, too long) refuses instead of falling
/// back: the operator wrote it, and the certificates would carry a name nobody can reach. So does
/// a kernel name that is empty or invalid, such as the `(none)` Linux reports while none is set.
/// A read that fails (not "absent") refuses too, so nothing is guessed.
pub(crate) fn resolve(sys: &dyn Sys) -> Result<Hostname, UpError> {
    let (source, text) = match sys.read_host(ETC)? {
        Some(t) if !t.trim().is_empty() => (HostnameSource::Etc, t),
        file => {
            let source = if file.is_some() {
                HostnameSource::KernelEmpty
            } else {
                HostnameSource::KernelMissing
            };
            let t = sys.read_host(KERNEL)?.unwrap_or_default();
            (source, t)
        }
    };
    let from = if source == HostnameSource::Etc {
        ETC
    } else {
        KERNEL
    };
    let name = text.trim();
    if !valid(name) {
        return Err(UpError::Failed(match source {
            HostnameSource::Etc => format!("{from} does not hold a usable host name"),
            _ => format!(
                "no usable host name: {ETC} is {}, and {from} has none; set one with \
                 `hostnamectl set-hostname <name>`",
                if source == HostnameSource::KernelMissing {
                    "missing"
                } else {
                    "empty"
                }
            ),
        }));
    }
    Ok(Hostname {
        name: name.to_owned(),
        source,
    })
}

/// Letters, digits, `-`, `.` and `_`, from 1 to 253 bytes, not starting with `-` or `.`.
fn valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_LEN
        && !name.starts_with(['-', '.'])
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'))
}

#[cfg(test)]
#[path = "hostname_tests.rs"]
mod tests;

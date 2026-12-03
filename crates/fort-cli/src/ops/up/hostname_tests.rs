use std::collections::HashMap;
use std::io::ErrorKind;

use fort_core::time::TimestampMs;

use super::super::super::sys::{Cmd, CmdOutput, SysError};
use super::*;

type Answer = Result<Option<String>, SysError>;

/// A host whose only readable files are the two host name files.
struct Host(HashMap<&'static str, Answer>);

impl Host {
    fn new(etc: Option<&str>, kernel: Option<&str>) -> Self {
        let text = |t: Option<&str>| Ok(t.map(str::to_owned));
        Self(HashMap::from([(ETC, text(etc)), (KERNEL, text(kernel))]))
    }
}

impl Sys for Host {
    fn euid(&self) -> u32 {
        0
    }
    fn now(&self) -> TimestampMs {
        TimestampMs::from_millis(1)
    }
    fn run(&self, _cmd: &Cmd) -> Result<CmdOutput, SysError> {
        unreachable!("the host name needs no program")
    }
    fn read_host(&self, abs: &str) -> Answer {
        self.0.get(abs).cloned().unwrap_or(Ok(None))
    }
    fn host_exists(&self, _abs: &str) -> bool {
        false
    }
}

fn got(etc: Option<&str>, kernel: Option<&str>) -> Result<(String, HostnameSource), String> {
    resolve(&Host::new(etc, kernel))
        .map(|h| (h.name, h.source))
        .map_err(|e| e.to_string())
}

#[test]
fn file_present_wins_over_the_kernel() {
    assert_eq!(
        got(Some("fort-vm\n"), Some("other\n")),
        Ok(("fort-vm".into(), HostnameSource::Etc))
    );
}

#[test]
fn file_missing_falls_back_to_the_kernel() {
    assert_eq!(
        got(None, Some("gce-vm.c.proj.internal\n")),
        Ok((
            "gce-vm.c.proj.internal".into(),
            HostnameSource::KernelMissing
        ))
    );
}

#[test]
fn file_empty_falls_back_to_the_kernel() {
    for empty in ["", "\n", "  \n\t"] {
        assert_eq!(
            got(Some(empty), Some("gce-vm\n")),
            Ok(("gce-vm".into(), HostnameSource::KernelEmpty)),
            "{empty:?}"
        );
    }
}

#[test]
fn neither_source_refuses() {
    for (etc, kernel) in [
        (None, None),
        (Some(""), Some("")),
        (None, Some("\n")),
        // What Linux reports while no host name is set.
        (None, Some("(none)\n")),
        (Some(""), Some("(none)\n")),
    ] {
        let e = got(etc, kernel).unwrap_err();
        assert!(e.contains("no usable host name"), "{etc:?} {kernel:?}: {e}");
        assert!(e.contains("hostnamectl set-hostname"), "{e}");
    }
}

#[test]
fn a_file_with_a_bad_name_refuses_and_is_not_skipped() {
    for bad in ["has space", "-lead", ".lead", "caf\u{e9}", "a\nb", "(none)"] {
        let e = got(Some(bad), Some("gce-vm")).unwrap_err();
        assert!(e.contains("/etc/hostname does not hold"), "{bad:?}: {e}");
    }
    let long = "a".repeat(254);
    assert!(got(Some(&long), Some("gce-vm")).is_err());
    assert!(got(None, Some(&long)).is_err());
    assert!(got(Some(&"a".repeat(253)), None).is_ok());
}

#[test]
fn an_unreadable_file_refuses_and_does_not_fall_back() {
    let denied = SysError::Io {
        path: ETC.into(),
        kind: ErrorKind::PermissionDenied,
    };
    let mut host = Host::new(None, Some("gce-vm"));
    host.0.insert(ETC, Err(denied.clone()));
    assert_eq!(resolve(&host), Err(UpError::Sys(denied)));
    // The kernel's own read failing refuses too.
    let mut host = Host::new(None, None);
    host.0.insert(
        KERNEL,
        Err(SysError::Io {
            path: KERNEL.into(),
            kind: ErrorKind::PermissionDenied,
        }),
    );
    assert!(matches!(resolve(&host), Err(UpError::Sys(_))));
}

#[test]
fn the_source_is_named_in_the_words_s02_prints() {
    assert_eq!(HostnameSource::Etc.word(), "/etc/hostname");
    assert!(HostnameSource::KernelMissing.word().starts_with("kernel;"));
    assert!(HostnameSource::KernelEmpty.word().contains("empty"));
}

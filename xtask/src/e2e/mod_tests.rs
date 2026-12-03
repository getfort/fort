//! `--suite` as a `[[test]]` target, and where the suite may run.

use super::host::{self, Env, Place};
use super::{Opts, test_targets};

const MANIFEST: &str = "[package]\nname = \"fort-e2e\"\n\n[[test]]\nname = \"smoke\"\n\n\
                        [[test]]\nname = \"beacon\"\n";

fn env(gha: Option<&str>, runner: Option<&str>, marker: bool) -> Env {
    Env {
        github_actions: gha.map(str::to_owned),
        runner_environment: runner.map(str::to_owned),
        marker,
    }
}

#[test]
fn e2e_args_and_place() {
    // The suites are the `[[test]]` targets; anything else is refused.
    assert_eq!(test_targets(MANIFEST).unwrap(), ["smoke", "beacon"]);
    assert!(
        test_targets("[package]\nname = \"x\"\n")
            .unwrap()
            .is_empty()
    );
    assert!(test_targets("not toml [").is_err());
    let root = std::env::temp_dir().join(format!("fort-e2e-opts-{}", std::process::id()));
    let manifest = root.join(super::HARNESS_MANIFEST);
    std::fs::create_dir_all(manifest.parent().unwrap()).unwrap();
    std::fs::write(&manifest, MANIFEST).unwrap();
    let opts = Opts::parse(&root, None, false).unwrap();
    assert_eq!((opts.suite.as_str(), opts.keep), ("smoke", false));
    assert_eq!(
        Opts::parse(&root, Some("beacon"), true).unwrap().suite,
        "beacon"
    );
    assert!(Opts::parse(&root, Some("nope"), false).is_err());
    assert!(Opts::parse(&root, Some(""), false).is_err());
    std::fs::remove_dir_all(&root).unwrap();
    // A developer's machine gets a VM; only a hosted runner or a marked host runs in place.
    assert_eq!(host::place(&env(None, None, false)), Place::Vm);
    assert_eq!(
        host::place(&env(Some("true"), Some("github-hosted"), false)),
        Place::InPlace
    );
    assert_eq!(host::place(&env(None, None, true)), Place::InPlace);
    // A self-hosted runner, or GITHUB_ACTIONS alone, is not disposable.
    assert_eq!(
        host::place(&env(Some("true"), Some("self-hosted"), false)),
        Place::Vm
    );
    assert_eq!(host::place(&env(Some("true"), None, false)), Place::Vm);
    assert_eq!(
        host::place(&env(Some("false"), Some("github-hosted"), false)),
        Place::Vm
    );
}

#[test]
fn preflight_parsers() {
    let ok = "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n";
    assert!(host::check_os(ok).is_ok());
    assert!(host::check_os("ID=ubuntu\nVERSION_ID=\"22.04\"\n").is_err());
    assert!(host::check_os("ID=debian\nVERSION_ID=\"12\"\n").is_err());
    assert!(host::check_os("").is_err());
    assert!(host::check_docker("28.0.1\n").is_ok());
    assert!(host::check_docker("27.5.1").is_err());
    assert!(host::check_docker("").is_err());
}

#[test]
fn the_hosts_line_is_read_without_its_actions() {
    let text = "passwd: files\nhosts:          files mdns4_minimal [NOTFOUND=return] dns # c\n";
    assert_eq!(
        host::nss_hosts_sources(text),
        Some(vec![
            "files".to_owned(),
            "mdns4_minimal".to_owned(),
            "dns".to_owned()
        ])
    );
    assert_eq!(
        host::nss_hosts_sources("hosts: resolve [!UNAVAIL=return] files dns\n"),
        Some(vec![
            "resolve".to_owned(),
            "files".to_owned(),
            "dns".to_owned()
        ])
    );
    assert_eq!(host::nss_hosts_sources("passwd: files\n"), None);
    // A commented-out line is not the line.
    assert_eq!(host::nss_hosts_sources("# hosts: resolve\n"), None);
}

#[test]
fn a_clean_resolver_path_passes() {
    // contract: ARC-006
    let ok = Ok("hosts: files dns\n".to_owned());
    assert!(host::check_resolver_path(ok, false).is_ok());
    assert!(host::has_libnss_resolve(
        ["libc.so.6", "libnss_resolve.so.2"].into_iter()
    ));
    assert!(!host::has_libnss_resolve(
        ["libnss_dns.so.2", "libnss_files.so.2"].into_iter()
    ));
}

#[test]
fn a_hosts_line_with_resolve_is_refused() {
    // contract: ARC-006
    let text = Ok("hosts: files resolve [!UNAVAIL=return] dns\n".to_owned());
    let why = host::check_resolver_path(text, false)
        .unwrap_err()
        .to_string();
    assert!(why.contains("lists `resolve`"), "{why}");
}

#[test]
fn an_installed_libnss_resolve_is_refused() {
    // contract: ARC-006
    let why = host::check_resolver_path(Ok("hosts: files dns\n".to_owned()), true)
        .unwrap_err()
        .to_string();
    assert!(why.contains("libnss_resolve is installed"), "{why}");
}

#[test]
fn an_unreadable_or_hostless_nsswitch_is_refused() {
    // contract: ARC-006
    let unreadable = host::check_resolver_path(Err("Permission denied".to_owned()), false);
    assert!(unreadable.unwrap_err().to_string().contains("cannot tell"));
    let hostless = host::check_resolver_path(Ok("passwd: files\n".to_owned()), false);
    assert!(
        hostless
            .unwrap_err()
            .to_string()
            .contains("no `hosts:` line")
    );
}

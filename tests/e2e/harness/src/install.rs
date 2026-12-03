//! The install helper and a second logged-in CLI user, for suites that need more than the
//! installing user (M18b–M18d). `fort up` runs offline against the staged tarball and images,
//! with the fake IdP as issuer; a second user signs in through the IdP's device flow.

use std::io;
use std::path::Path;

use crate::cli::Cli;

/// Where the harness hosts the fake model server: an address on a dummy interface, outside the
/// destinations `RegisterProvider` forbids (PRV-010 forbids docker0, the API and Fort's own
/// addresses). The guard lets it through as an internal destination.
pub const FAKE_MODEL_ADDR: &str = "198.19.0.10";

/// Where `fort up` links the `fort` it installed. A person the suite signs in as another OS user
/// runs this one, not the staged binary: the staged one sits under the checkout, which on a
/// GitHub-hosted runner is in a home directory that user cannot enter.
pub const INSTALLED_FORT: &str = "/opt/fort/current/bin/fort";

/// The extra `fort up` arguments for this machine: `--override-check disk` on a GitHub-hosted
/// runner only. Those runners' disks are small and, once the suite is built, hold under the
/// 10 GiB the `disk` prerequisite wants; they are thrown away after the run. Every other host
/// (the golden image, the build VM, a person's machine) installs with every check on.
pub fn disk_override(
    github_actions: Option<&str>,
    runner_environment: Option<&str>,
) -> Vec<String> {
    let hosted = github_actions == Some("true") && runner_environment == Some("github-hosted");
    if hosted {
        ["--override-check", "disk"].map(str::to_owned).to_vec()
    } else {
        Vec::new()
    }
}

/// [`disk_override`] for this machine.
pub fn runner_overrides() -> Vec<String> {
    disk_override(
        std::env::var("GITHUB_ACTIONS").ok().as_deref(),
        std::env::var("RUNNER_ENVIRONMENT").ok().as_deref(),
    )
}

/// The `fort up` arguments for an offline install against the fake IdP at `issuer`.
pub fn up_args(issuer: &str, tarball: &Path, images_dir: &Path) -> Vec<String> {
    [
        "up",
        "--yes",
        // The listener snapshot (ARC-007) and the guard expect the API on loopback; without
        // this `fort up` binds the default-route interface's address.
        "--api-addr",
        "127.0.0.1",
        "--oidc-issuer",
        issuer,
        "--oidc-client-id",
        "fort-e2e",
        "--openshell-tarball",
        &tarball.to_string_lossy(),
        "--images-dir",
        &images_dir.to_string_lossy(),
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The `fort up` arguments for an offline install with local accounts and no identity provider
/// (M25d): the console's safe defaults, no `--oidc-*`, and the first administrator's password
/// in a private file.
pub fn up_local_args(tarball: &Path, images_dir: &Path) -> Vec<String> {
    [
        "up",
        "--yes",
        "--api-addr",
        "127.0.0.1",
        "--local-auth",
        "--openshell-tarball",
        &tarball.to_string_lossy(),
        "--images-dir",
        &images_dir.to_string_lossy(),
    ]
    .map(str::to_owned)
    .to_vec()
}

/// Installs Fort as a guarded call; the staged `fort` finds `fortd` next to it.
pub fn up(
    cli: &Cli,
    fort: &str,
    issuer: &str,
    tarball: &Path,
    images_dir: &Path,
) -> io::Result<()> {
    let mut args = up_args(issuer, tarball, images_dir);
    args.extend(runner_overrides());
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = cli.fort(fort, &refs)?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "fort up failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// [`up`] with local accounts and no identity provider.
pub fn up_local(cli: &Cli, fort: &str, tarball: &Path, images_dir: &Path) -> io::Result<String> {
    let mut args = up_local_args(tarball, images_dir);
    args.extend(runner_overrides());
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = cli.fort(fort, &refs)?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(io::Error::other(format!(
            "fort up --local-auth failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// The device-flow user code (`ABCD-EFGH`) in the CLI's sign-in output.
pub fn parse_user_code(output: &str) -> Option<String> {
    output
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .find(|t| {
            let (a, b) = t.split_once('-').unwrap_or_default();
            a.len() == 4
                && b.len() == 4
                && t.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
        })
        .map(str::to_owned)
}

/// `sudo -u <os_user> <fort> login`, as a guarded call's argv.
pub fn login_argv(os_user: &str, fort: &str) -> Vec<String> {
    ["sudo", "-u", os_user, fort, "login"]
        .map(str::to_owned)
        .to_vec()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        FAKE_MODEL_ADDR, INSTALLED_FORT, disk_override, login_argv, parse_user_code, up_args,
        up_local_args,
    };

    // contract: OPS-005 (the `disk` check is skipped only on a GitHub-hosted runner)
    #[test]
    fn the_disk_check_is_overridden_only_on_a_hosted_runner() {
        let hosted = disk_override(Some("true"), Some("github-hosted"));
        assert_eq!(hosted, ["--override-check", "disk"]);
        for (actions, environment) in [
            (None, None),
            (Some("true"), None),
            (Some("true"), Some("self-hosted")),
            (Some("false"), Some("github-hosted")),
            (None, Some("github-hosted")),
        ] {
            assert!(
                disk_override(actions, environment).is_empty(),
                "{actions:?} {environment:?}: every check stays on"
            );
        }
        // Nothing else is ever overridden by the install helpers' own arguments.
        for args in [
            up_args(
                "https://i",
                Path::new("/r/gw.tar.gz"),
                Path::new("/r/images"),
            ),
            up_local_args(Path::new("/r/gw.tar.gz"), Path::new("/r/images")),
        ] {
            assert!(!args.iter().any(|a| a == "--override-check"));
        }
    }

    #[test]
    fn a_person_runs_the_fort_that_fort_up_installed() {
        // The staged binary sits under the checkout; another OS user cannot enter a runner's home.
        assert_eq!(INSTALLED_FORT, "/opt/fort/current/bin/fort");
        assert_eq!(
            login_argv("bob", INSTALLED_FORT),
            ["sudo", "-u", "bob", INSTALLED_FORT, "login"]
        );
    }

    // contract: OPS-019
    #[test]
    fn a_local_install_names_no_identity_provider() {
        let args = up_local_args(Path::new("/r/gw.tar.gz"), Path::new("/r/images"));
        assert!(args.contains(&"--local-auth".to_owned()));
        assert!(
            !args
                .iter()
                .any(|a| a.starts_with("--oidc") || a == "--console-oidc-client-id")
        );
        assert!(args.windows(2).any(|w| w == ["--api-addr", "127.0.0.1"]));
    }

    #[test]
    fn up_installs_offline_against_the_fake_idp() {
        let args = up_args(
            "https://127.0.0.1:4443",
            Path::new("/r/gw.tar.gz"),
            Path::new("/r/images"),
        );
        assert_eq!(args[0], "up");
        assert!(
            args.windows(2)
                .any(|w| w == ["--oidc-issuer", "https://127.0.0.1:4443"])
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["--openshell-tarball", "/r/gw.tar.gz"])
        );
        assert!(args.windows(2).any(|w| w == ["--images-dir", "/r/images"]));
        assert!(args.contains(&"--yes".to_owned()));
        assert!(args.windows(2).any(|w| w == ["--api-addr", "127.0.0.1"]));
    }

    #[test]
    fn user_code_is_found_in_sign_in_output() {
        let out = "To sign in, open https://127.0.0.1:4443/device and enter the code WXYZ-1234\n";
        assert_eq!(parse_user_code(out).as_deref(), Some("WXYZ-1234"));
        assert_eq!(parse_user_code("no code here, device-code flow"), None);
        assert_eq!(
            login_argv("bob", "/opt/fort/fort"),
            ["sudo", "-u", "bob", "/opt/fort/fort", "login"]
        );
    }

    // contract: PRV-010 (the fake provider must not sit in the set RegisterProvider forbids)
    #[test]
    fn the_fake_model_address_is_outside_the_forbidden_set() {
        let addr: std::net::Ipv4Addr = FAKE_MODEL_ADDR.parse().expect("an IPv4 address");
        let inside = |net: [u8; 4], prefix: u32| {
            let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
            u32::from(addr) & mask == u32::from(std::net::Ipv4Addr::from(net)) & mask
        };
        assert!(!addr.is_loopback() && !addr.is_unspecified());
        // docker0 (Docker's default, 172.17.0.1), the tools subnet (172.30.0.0/24) and the
        // runner's veth pair (198.18.0.0/24) are all forbidden or in use.
        assert!(!inside([172, 17, 0, 0], 16));
        assert!(!inside([172, 30, 0, 0], 24));
        assert!(!inside([198, 18, 0, 0], 24));
    }
}

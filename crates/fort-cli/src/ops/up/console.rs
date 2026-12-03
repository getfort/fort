//! The operator console for `fort up` (SPA-395): the flags, the state they and the record make,
//! and the checks that run before anything changes (design/17 §5). Usage errors exit 2; a file
//! `fortd` could not open exits 3 (`UpError::Refused`).

use std::fs;
use std::io::Read as _;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fort_config::console::ConsoleConfig;
use fort_config::install_record::{InstallRecord, RecordedConsole, RecordedInputs};
use fort_config::{ConfigError, Ctx};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::super::oflag::{O_NOFOLLOW, O_NONBLOCK};
use super::super::render_files::{ConsoleInputs, fortd_sandbox};
use super::super::sys::{Cmd, bin};
use super::config::daemon_config;
use super::params::Params;
use super::{UpCtx, UpError};
use crate::cmd::ops::UpArgs;

/// The most bytes of a client secret `fortd` reads.
const MAX_SECRET: u64 = 4096;
/// The largest certificate or key file read to check it (a chain of a few certificates is under 64 KiB).
const MAX_PEM: u64 = 1 << 20;

/// The probe's deadline: a transient unit that runs `test -r`.
const PROBE_DEADLINE: Duration = Duration::from_secs(30);

/// Where `fortd` cannot see files: `fortd.service` has `ProtectHome=yes` and `PrivateTmp=yes`.
const HIDDEN: [&str; 4] = ["/home", "/root", "/run/user", "/tmp"];

/// The `--console-*` flags as given.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsoleFlags {
    /// `--console` (`Some(true)`) or `--no-console` (`Some(false)`).
    pub enable: Option<bool>,
    /// `--console-listen`.
    pub listen: Option<SocketAddr>,
    /// `--console-public-url`.
    pub public_url: Option<String>,
    /// `--console-tls-cert`.
    pub tls_cert: Option<PathBuf>,
    /// `--console-tls-key`.
    pub tls_key: Option<PathBuf>,
    /// `--console-environment-name`.
    pub environment_name: Option<String>,
    /// `--console-oidc-client-id`.
    pub oidc_client_id: Option<String>,
    /// `--console-oidc-client-secret-file`.
    pub oidc_client_secret_file: Option<PathBuf>,
}

impl ConsoleFlags {
    /// The flags as `fort up` was given them.
    pub(crate) fn from_args(a: &UpArgs) -> Self {
        Self {
            enable: match (a.console, a.no_console) {
                (true, _) => Some(true),
                (false, true) => Some(false),
                (false, false) => None,
            },
            listen: a.console_listen,
            public_url: a.console_public_url.clone(),
            tls_cert: a.console_tls_cert.clone(),
            tls_key: a.console_tls_key.clone(),
            environment_name: a.console_environment_name.clone(),
            oidc_client_id: a.console_oidc_client_id.clone(),
            oidc_client_secret_file: a.console_oidc_client_secret_file.clone(),
        }
    }

    /// Whether any `--console-*` setting (not `--console` or `--no-console`) was given.
    fn any_setting(&self) -> bool {
        self.listen.is_some()
            || self.public_url.is_some()
            || self.tls_cert.is_some()
            || self.tls_key.is_some()
            || self.environment_name.is_some()
            || self.oidc_client_id.is_some()
            || self.oidc_client_secret_file.is_some()
    }
}

pub(super) fn from_record(c: &RecordedConsole) -> ConsoleInputs {
    ConsoleInputs {
        listen: c.listen,
        public_url: c.public_url.clone(),
        tls_cert: c.tls_cert.clone(),
        tls_key: c.tls_key.clone(),
        environment_name: c.environment_name.clone(),
        oidc_client_id: c.oidc_client_id.clone(),
        oidc_client_secret_file: c.oidc_client_secret_file.clone(),
    }
}

/// The record's `inputs.console` for `c`: paths, never contents.
pub(crate) fn to_recorded(c: &ConsoleInputs) -> RecordedConsole {
    RecordedConsole {
        listen: c.listen,
        public_url: c.public_url.clone(),
        tls_cert: c.tls_cert.clone(),
        tls_key: c.tls_key.clone(),
        environment_name: c.environment_name.clone(),
        oidc_client_id: c.oidc_client_id.clone(),
        oidc_client_secret_file: c.oidc_client_secret_file.clone(),
    }
}

/// The safe defaults an enabled console with no stored settings runs with.
fn default_inputs() -> ConsoleInputs {
    let d = ConsoleConfig::default();
    ConsoleInputs {
        listen: d.listen,
        public_url: d.public_url,
        tls_cert: None,
        tls_key: None,
        environment_name: None,
        oidc_client_id: None,
        oidc_client_secret_file: None,
    }
}

/// The console settings a record stands for: its stored settings, or the safe defaults when it
/// carries only an enabled marker (the accepted resolution table, SPA-515); `None` when off.
pub(super) fn recorded(inputs: Option<&RecordedInputs>) -> Option<ConsoleInputs> {
    let i = inputs?;
    i.console
        .as_ref()
        .map(from_record)
        .or_else(|| (i.console_enabled == Some(true)).then(default_inputs))
}

/// Resolves the choice before gathering host facts. Preserve ambiguous old opt-outs; never
/// let a changed daemon default silently reactivate them (SPA-515 coordinator decision).
fn enabled(flags: &ConsoleFlags, record: Option<&InstallRecord>) -> Result<bool, UpError> {
    let inputs = record.and_then(|r| r.inputs.as_ref());
    if inputs.is_some_and(|i| i.console_enabled == Some(false) && i.console.is_some()) {
        return Err(UpError::Refused(
            "install.json: console_enabled is false but console settings are recorded".into(),
        ));
    }
    Ok(flags.enable.unwrap_or_else(|| {
        inputs.map_or(record.is_none(), |i| {
            i.console_enabled.unwrap_or(i.console.is_some())
        })
    }))
}

/// Flags override the recorded enabled state and settings. Fresh installs default on;
/// absent/disabled legacy records stay off until `--console`. Settings while off are usage
/// errors, including settings beside `--no-console`.
pub(crate) fn resolve(
    flags: &ConsoleFlags,
    record: Option<&InstallRecord>,
) -> Result<Option<ConsoleInputs>, UpError> {
    let was = record
        .and_then(|r| r.inputs.as_ref())
        .and_then(|i| i.console.as_ref())
        .map(from_record);
    if !enabled(flags, record)? {
        if flags.any_setting() {
            return Err(UpError::Usage(
                if flags.enable == Some(false) {
                    "--no-console turns the console off: it takes no --console-* setting"
                } else {
                    "--console-* settings need --console (the console is recorded off)"
                }
                .into(),
            ));
        }
        return Ok(None);
    }
    let base = was.unwrap_or_else(default_inputs);
    let pick = |new: &Option<PathBuf>, old: Option<PathBuf>| new.clone().or(old);
    Ok(Some(ConsoleInputs {
        listen: flags.listen.unwrap_or(base.listen),
        public_url: flags.public_url.clone().unwrap_or(base.public_url),
        tls_cert: pick(&flags.tls_cert, base.tls_cert),
        tls_key: pick(&flags.tls_key, base.tls_key),
        environment_name: flags.environment_name.clone().or(base.environment_name),
        oidc_client_id: flags.oidc_client_id.clone().or(base.oidc_client_id),
        oidc_client_secret_file: pick(&flags.oidc_client_secret_file, base.oidc_client_secret_file),
    }))
}

/// `fort-config`'s validation of the effective config (the API address known, defaulted or
/// not): only the `console.*` violations count, as an unresolved default elsewhere is not about
/// the flags. A usage error (exit 2).
pub(crate) fn validate(p: &Params) -> Result<(), UpError> {
    if p.console.is_none() {
        return Ok(());
    }
    let cfg = daemon_config(p)?;
    match cfg.validate(Ctx::default()) {
        Err(ConfigError::Invalid(v)) => {
            let bad: Vec<String> = v
                .iter()
                .filter(|x| x.key.starts_with("console."))
                .map(ToString::to_string)
                .collect();
            if bad.is_empty() {
                Ok(())
            } else {
                let mut why = bad.join("; ");
                if v.iter().any(|x| x.key == "console.oidc.issuer") {
                    why.push_str(
                        "; configure OIDC with --oidc-issuer and --oidc-client-id, or pass --no-console",
                    );
                }
                Err(UpError::Usage(why))
            }
        }
        _ => Ok(()),
    }
}

/// What the ports check cannot say: whether an IPv6 address other than the loopback is on this
/// host (only IPv4 addresses are listed). `fort up` goes on, and if `fortd` cannot bind it, S18
/// fails with `fortd`'s own reason and how to recover (coordinator decision on #277).
pub(crate) fn unverified_note(listen: SocketAddr) -> Option<String> {
    let ip = listen.ip().to_canonical();
    (ip.is_ipv6() && !ip.is_loopback() && !ip.is_unspecified()).then(|| {
        format!(
            "console {listen}: cannot confirm this IPv6 address is on this host; fortd will refuse to start if it is not"
        )
    })
}

fn refuse(path: &Path, why: &str) -> UpError {
    UpError::Refused(format!("{}: {why}", path.display()))
}

/// What `fortd` requires of a console file's mode.
#[derive(Clone, Copy)]
enum Mode {
    /// Exactly this (`fortd` start-up, `bins/fortd/src/keys.rs`: the key 0600, the certificate
    /// 0644); anything else exits 78.
    Exact(u32),
    /// No group or other bit (`fort-console` `read_secret`: 0600 or tighter).
    Private,
}

/// The files `fortd` must read, in probe order: the certificate, the key, the client secret.
fn files(c: &ConsoleInputs) -> Vec<(&'static str, &Path, Mode)> {
    let mut v = Vec::new();
    if let Some(p) = &c.tls_cert {
        v.push(("certificate", p.as_path(), Mode::Exact(0o644)));
    }
    if let Some(p) = &c.tls_key {
        v.push(("key", p.as_path(), Mode::Exact(0o600)));
    }
    if let Some(p) = &c.oidc_client_secret_file {
        v.push(("client secret", p.as_path(), Mode::Private));
    }
    v
}

/// SEC-001 and what `fortd` itself requires: a console file is a regular file (not a symlink),
/// owned by `fort`, with the mode `want` says; the client secret holds one line. Reads nothing
/// past one small file.
fn check_file(
    ctx: &UpCtx<'_>,
    what: &str,
    path: &Path,
    fort_uid: u32,
    want: Mode,
) -> Result<(), UpError> {
    let real = ctx.layout.path(&path.to_string_lossy());
    let meta =
        fs::symlink_metadata(&real).map_err(|_| refuse(path, &format!("the {what} is missing")))?;
    if meta.file_type().is_symlink() {
        return Err(refuse(path, &format!("the {what} is a symlink")));
    }
    if !meta.is_file() {
        return Err(refuse(path, &format!("the {what} is not a regular file")));
    }
    if meta.uid() != fort_uid {
        return Err(refuse(path, &format!("the {what} must be owned by fort")));
    }
    match want {
        Mode::Exact(mode) if meta.mode() & 0o7777 != mode => {
            return Err(refuse(
                path,
                &format!("the {what} must be mode {mode:04o} exactly, as fortd requires"),
            ));
        }
        Mode::Private if meta.mode() & 0o177 != 0 => {
            return Err(refuse(
                path,
                &format!("the {what} must be mode 0600, nothing wider"),
            ));
        }
        _ => {}
    }
    if what == "client secret" {
        // What `fortd` itself accepts (`fort-console` `read_secret`): at most 4 KiB, UTF-8, one
        // non-empty line, no control character; refusing here keeps a secret that would stop
        // `fortd` from ever being written into its config.
        if meta.len() > MAX_SECRET {
            return Err(refuse(path, "the client secret is larger than 4 KiB"));
        }
        let mut f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(&real)
            .map_err(|_| refuse(path, "the client secret cannot be read"))?;
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        (&mut f)
            .take(MAX_SECRET + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| refuse(path, "the client secret cannot be read"))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| refuse(path, "the client secret is not UTF-8 text"))?;
        let line = text.trim_end_matches(['\n', '\r']);
        if bytes.len() as u64 > MAX_SECRET || line.is_empty() || line.chars().any(char::is_control)
        {
            return Err(refuse(path, "the client secret must be one non-empty line"));
        }
    }
    Ok(())
}

/// What `fortd`'s `load_tls` (`fort-console`) does with the files: the certificate holds at least
/// one PEM certificate, the key parses, and the key is the certificate's (rustls's own check).
/// A file that fails it makes `fortd` exit 78 after `fort up` has changed things, so it is refused
/// first. Nothing of either file is put in a message.
fn check_tls_pair(ctx: &UpCtx<'_>, cert: &Path, key: &Path) -> Result<(), UpError> {
    let read = |path: &Path, what: &str| -> Result<zeroize::Zeroizing<Vec<u8>>, UpError> {
        let real = ctx.layout.path(&path.to_string_lossy());
        let cannot = || refuse(path, &format!("the {what} cannot be read"));
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(&real)
            .map_err(|_| cannot())?;
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        file.take(MAX_PEM + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| cannot())?;
        if bytes.len() as u64 > MAX_PEM {
            return Err(refuse(path, &format!("the {what} is larger than 1 MiB")));
        }
        Ok(bytes)
    };
    let (cert_pem, key_pem) = (read(cert, "certificate")?, read(key, "key")?);
    let chain = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| refuse(cert, "the certificate does not parse as PEM"))?;
    if chain.is_empty() {
        return Err(refuse(cert, "the certificate file holds no certificate"));
    }
    let key_der = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|_| refuse(key, "the key does not parse as PEM"))?;
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| refuse(cert, "TLS protocol versions are unavailable"))?
        .with_no_client_auth()
        .with_single_cert(chain, key_der)
        .map(drop)
        .map_err(|_| {
            refuse(
                cert,
                "the certificate and the key do not match, or the key type is not supported",
            )
        })
}

/// The probe's argument list: `fortd`'s own sandbox properties, then `test -r path`.
pub(crate) fn probe_args(sandbox: &[(String, String)], path: &Path) -> Vec<String> {
    let mut a: Vec<String> = [
        "--wait",
        "--pipe",
        "--quiet",
        "--collect",
        "--uid=fort",
        "--gid=fort",
    ]
    .map(String::from)
    .into();
    for (k, v) in sandbox {
        a.extend(["-p".into(), format!("{k}={v}")]);
    }
    a.extend([
        "--".into(),
        bin::TEST.into(),
        "-r".into(),
        path.to_string_lossy().into_owned(),
    ]);
    a
}

/// Before any step: the console's files are ones `fortd` can really open. The early message for
/// a location its unit hides, the SEC-001 checks (exit 3), then the `systemd-run` probe as
/// `fort` with the unit's sandbox (not in a dry run, which starts no unit). A probe that fails
/// or cannot run refuses.
pub(crate) fn check_files(ctx: &UpCtx<'_>, p: &Params, probe: bool) -> Result<(), UpError> {
    let Some(c) = &p.console else {
        return Ok(());
    };
    let all = files(c);
    if all.is_empty() {
        return Ok(());
    }
    for (what, path, _) in &all {
        let hidden = HIDDEN
            .iter()
            .any(|d| path.starts_with(d) && path.as_os_str().len() >= d.len());
        if hidden {
            return Err(refuse(
                path,
                &format!(
                    "the {what} is in a place fortd cannot see (ProtectHome and PrivateTmp); put it under /etc/fort/"
                ),
            ));
        }
    }
    let Some(ids) = &p.ids else {
        // With local accounts the first run must keep `--local-auth`: it creates the first
        // administrator without a token, and a run without it would issue the 24-hour one.
        let again = if p.local.is_some() {
            "run `sudo fort up --local-auth` once without the console files (the console starts \
             with its safe defaults), put the files under /etc/fort/ owned by fort, and run \
             `sudo fort up --local-auth` again with them"
        } else {
            "run `sudo fort up` once without the console flags, put the files under /etc/fort/ \
             owned by fort, and run it again with them"
        };
        return Err(UpError::Refused(format!(
            "the `fort` account does not exist yet, so whether fortd can read the console files \
             cannot be checked: {again}"
        )));
    };
    for (what, path, want) in &all {
        check_file(ctx, what, path, ids.fort.uid, *want)?;
    }
    if let (Some(cert), Some(key)) = (&c.tls_cert, &c.tls_key) {
        check_tls_pair(ctx, cert, key)?;
    }
    if !probe {
        return Ok(());
    }
    let cfg = daemon_config(p)?;
    let sandbox = fortd_sandbox(&cfg);
    for (_, path, _) in &all {
        let args = probe_args(&sandbox, path);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = ctx
            .sys
            .run(&Cmd::with_deadline(bin::SYSTEMD_RUN, &refs, PROBE_DEADLINE))
            .map_err(|e| refuse(path, &format!("could not be probed as fortd ({e})")))?;
        if !out.ok() {
            return Err(refuse(
                path,
                "fortd cannot read it (tested as fort, with the unit's sandbox); fix its owner, mode or location",
            ));
        }
    }
    Ok(())
}

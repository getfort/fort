//! The store layout backup and restore support: the default one, as `fortd.toml`, `gateway.toml`
//! and the two units' environments describe it (design/11 §3.15.4).

use std::path::Path;

use super::super::keys::io_err;
use super::super::sys::{Cmd, bin, must};
use super::super::up::UpCtx;
use super::BackupError;
use super::manifest::{GATEWAY_KEK, LEDGER_DB, STATE_DB, listed_file, under};

/// The relay's clock marks, `attest.high_water_file`'s default (design/10 §3.7). Backup leaves
/// it out and restore leaves the live file as it is, so a restore never lowers it.
const RELAY_MARKS: &str = "/var/lib/fort/relay-high-water";

/// Whether the string `s` under `key` names a file: it is absolute, holds a `${…}` placeholder or
/// is a `sqlite:` or `file:` URL; or the setting is named like a path (`…_path`, `…_file`,
/// `…_dir`, `…_db`), or the value ends like a key, certificate or database file. A URL
/// (`scheme://`) is not a file. A relative one is refused later, since it resolves against a
/// directory the archive does not know.
fn pathlike(key: &str, s: &str) -> bool {
    if ["/", "${", "sqlite:", "file:"]
        .iter()
        .any(|p| s.starts_with(p))
    {
        return true;
    }
    if s.contains("://") {
        return false;
    }
    let name = key.rsplit('.').next().unwrap_or(key);
    let hinted = ["_path", "_paths", "_file", "_dir", "_db"]
        .iter()
        .any(|h| name.ends_with(h));
    let ext = Path::new(s).extension().and_then(|e| e.to_str());
    hinted
        || ext.is_some_and(|e| {
            [
                "pem", "key", "bin", "db", "toml", "json", "crt", "cert", "kid", "token",
            ]
            .contains(&e)
        })
}

/// Every path-like string value in `t` (see [`pathlike`]), with its dotted key.
fn path_values(prefix: &str, v: &toml::Value, out: &mut Vec<(String, String)>) {
    match v {
        toml::Value::String(s) if pathlike(prefix, s) => {
            out.push((prefix.to_owned(), s.clone()));
        }
        toml::Value::Table(t) => {
            for (k, v) in t {
                path_values(
                    &format!("{prefix}{}{k}", if prefix.is_empty() { "" } else { "." }),
                    v,
                    out,
                );
            }
        }
        toml::Value::Array(a) => a.iter().for_each(|v| path_values(prefix, v, out)),
        _ => {}
    }
}

/// Whether the setting named by the last segment of `key` is a runtime location the archive does
/// not hold: a socket or the run directory. Every other path setting, keys and tokens included,
/// must be a file the archive holds, even when it points under `/run`.
fn runtime_key(key: &str) -> bool {
    let name = key.rsplit('.').next().unwrap_or(key);
    name == "run_dir" || name.ends_with("socket") || name.ends_with("socket_path")
}

/// A runtime location: [`runtime_key`] naming a path under `/run` or `/var/run`.
fn runtime_path(key: &str, path: &str) -> bool {
    runtime_key(key) && (under(path, "/run") || under(path, "/var/run"))
}

fn layout_refused(what: &str) -> BackupError {
    BackupError::Refused(format!(
        "{what} outside the default store layout; backup and restore support only the default layout under /var/lib/fort, /etc/fort and /etc/openshell"
    ))
}

/// `systemctl show -p <prop> --value <unit>`.
fn show(ctx: &UpCtx<'_>, unit: &str, prop: &str) -> Result<String, BackupError> {
    let args = ["show", "-p", prop, "--value", unit];
    Ok(must(ctx.sys, &Cmd::read(bin::SYSTEMCTL, &args))?.stdout)
}

/// `unit`'s environment (`Environment`, then each `EnvironmentFiles` file) as `KEY=value` items.
/// An `EnvironmentFile` pattern (`*`, `?`, `[`) refuses: it names files this cannot list. So does
/// one that is not a listed archived file (the shipped `/etc/fort/openshell-gateway.env` is): a
/// file outside the backup would keep its values through a restore while the files it goes with
/// were replaced.
pub(super) fn unit_env(ctx: &UpCtx<'_>, unit: &str) -> Result<Vec<(String, String)>, BackupError> {
    let mut text = show(ctx, unit, "Environment")?;
    for file in show(ctx, unit, "EnvironmentFiles")?.split_whitespace() {
        if file.starts_with('/') {
            if file.contains(['*', '?', '[']) {
                return Err(layout_refused(&format!(
                    "{unit}'s EnvironmentFile is a pattern"
                )));
            }
            if !listed_file(file) {
                return Err(layout_refused(&format!(
                    "{unit}'s EnvironmentFile {file} is not a file the backup holds, and is"
                )));
            }
            text.push('\n');
            text.push_str(&ctx.sys.read_host(file)?.unwrap_or_default());
        }
    }
    Ok(text
        .split_whitespace()
        .map(|item| {
            let item = item.trim_matches(['"', '\'']);
            let (k, v) = item.split_once('=').unwrap_or((item, ""));
            (k.to_owned(), v.to_owned())
        })
        .collect())
}

/// Refuses when fortd's unit environment sets a `FORT_*` key that relocates a path:
/// `FORT_DAEMON_*_DIR`, `FORT_STORE_*`, a key named like a path setting (`…_PATH`, `…_PATHS`,
/// `…_FILE`, `…_DIR`, `…_DB`, `…_SOCKET`), or a value that starts with `/` or holds a `${…}`
/// placeholder the daemon would expand to one.
fn check_unit_env(ctx: &UpCtx<'_>) -> Result<(), BackupError> {
    for (key, value) in unit_env(ctx, "fortd.service")? {
        let dir = key.starts_with("FORT_DAEMON_") && key.ends_with("_DIR");
        let named = ["_PATH", "_PATHS", "_FILE", "_DIR", "_DB", "_SOCKET"]
            .iter()
            .any(|s| key.ends_with(s));
        let path = dir
            || named
            || key.starts_with("FORT_STORE_")
            || value.starts_with('/')
            || (value.contains('/') && !value.contains("://"))
            || value.contains("${");
        if key.starts_with("FORT_") && path {
            return Err(layout_refused(&format!(
                "fortd.service's environment sets {key}"
            )));
        }
    }
    Ok(())
}

/// What the shipped units run: `fortd` with its one config file, the gateway with no arguments.
const FORTD_ARGS: [&str; 2] = ["--config", "/etc/fort/fortd.toml"];

/// Unit settings that move what a service sees or runs; the shipped units set none, so any is
/// refused (v0 supports the shipped units only): bind mounts and private roots (a path the
/// daemon uses is then not the file the backup reads), a working directory (relative paths),
/// and environment passed in or unset.
const UNSET_IN_SHIPPED_UNITS: [&str; 9] = [
    "BindPaths",
    "BindReadOnlyPaths",
    "TemporaryFileSystem",
    "RootDirectory",
    "RootImage",
    "MountImages",
    "WorkingDirectory",
    "PassEnvironment",
    "UnsetEnvironment",
];

/// The arguments (after the program) of every `ExecStart` in `systemctl show`'s text, which
/// prints each as `{ path=… ; argv[]=prog arg arg ; … }`.
fn exec_args(shown: &str) -> Vec<Vec<String>> {
    shown
        .split("argv[]=")
        .skip(1)
        .map(|rest| {
            let argv = rest.split(" ; ").next().unwrap_or_default();
            argv.split_whitespace().skip(1).map(str::to_owned).collect()
        })
        .collect()
}

/// Refuses a unit that does not run as shipped: another command line (a `--config` elsewhere
/// would make every path check read the wrong file), or any of [`UNSET_IN_SHIPPED_UNITS`].
fn check_unit_settings(ctx: &UpCtx<'_>, unit: &str, args: &[&str]) -> Result<(), BackupError> {
    let start = show(ctx, unit, "ExecStart")?;
    let runs = exec_args(&start);
    let shipped = !runs.is_empty()
        && runs
            .iter()
            .all(|a| a.iter().map(String::as_str).eq(args.iter().copied()));
    if !shipped {
        return Err(layout_refused(&format!(
            "{unit}'s ExecStart is not the shipped command"
        )));
    }
    for prop in UNSET_IN_SHIPPED_UNITS {
        if !show(ctx, unit, prop)?.trim().is_empty() {
            return Err(layout_refused(&format!("{unit} sets {prop}")));
        }
    }
    Ok(())
}

/// The gateway environment `openshell-gateway.service` renders. The first two are required:
/// they put `openshell.db` under `/var/lib/openshell/gateway` and name the config checked here.
const GATEWAY_ENV: [(&str, &str); 3] = [
    ("XDG_STATE_HOME", "/var/lib"),
    ("OPENSHELL_GATEWAY_CONFIG", "/etc/openshell/gateway.toml"),
    ("XDG_CONFIG_HOME", "/var/lib/openshell/.config"),
];
/// The other gateway settings the shipped environment file holds.
const GATEWAY_ALSO: [(&str, &str); 1] = [("OPENSHELL_TELEMETRY_ENABLED", "false")];
const GATEWAY_KEK_KEY: &str = "openshell.gateway.credential_storage.key_encryption_key_path";
/// The TLS and JWT settings `gateway.toml` must set to archived files. Left out, the gateway
/// picks a default location the archive does not hold.
const GATEWAY_PINNED: [&str; 6] = [
    "openshell.gateway.tls.cert_path",
    "openshell.gateway.tls.key_path",
    "openshell.gateway.tls.client_ca_path",
    "openshell.gateway.gateway_jwt.signing_key_path",
    "openshell.gateway.gateway_jwt.public_key_path",
    "openshell.gateway.gateway_jwt.kid_path",
];

/// Refuses a gateway whose storage a backup would miss: an environment that moves its state or
/// config, a `gateway.toml` that moves the key-encryption key, or any other path there that
/// the archive does not hold.
fn check_gateway(ctx: &UpCtx<'_>) -> Result<(), BackupError> {
    check_unit_settings(ctx, "openshell-gateway.service", &[])?;
    let env = unit_env(ctx, "openshell-gateway.service")?;
    for (key, value) in &env {
        // Every `XDG_*` and `OPENSHELL_*` setting must be one the shipped unit and its
        // environment file set: a relative path or a database URL there moves the gateway.
        let ours = key.starts_with("XDG_") || key.starts_with("OPENSHELL_");
        let shipped = GATEWAY_ENV.contains(&(key.as_str(), value.as_str()))
            || GATEWAY_ALSO.contains(&(key.as_str(), value.as_str()));
        if ours && !shipped {
            return Err(layout_refused(&format!(
                "openshell-gateway.service's environment sets {key}"
            )));
        }
    }
    for (key, value) in &GATEWAY_ENV[..2] {
        if !env.iter().any(|(k, v)| k == key && v == value) {
            return Err(layout_refused(&format!(
                "openshell-gateway.service's environment without {key}={value} puts state"
            )));
        }
    }
    let path = ctx.layout.path(GATEWAY_ENV[1].1);
    let text = std::fs::read_to_string(&path).map_err(io_err(&path))?;
    let cfg = text
        .parse::<toml::Table>()
        .map(toml::Value::Table)
        .map_err(|_| BackupError::Refused("/etc/openshell/gateway.toml does not parse".into()))?;
    let mut values = Vec::new();
    path_values("", &cfg, &mut values);
    if !values
        .iter()
        .any(|(k, v)| k == GATEWAY_KEK_KEY && v == GATEWAY_KEK)
    {
        return Err(layout_refused(&format!(
            "gateway.toml without {GATEWAY_KEK_KEY} = {GATEWAY_KEK} puts the key-encryption key"
        )));
    }
    for pinned in GATEWAY_PINNED {
        if !values.iter().any(|(k, _)| k == pinned) {
            return Err(layout_refused(&format!(
                "gateway.toml without {pinned}, which would default to a location the archive does not hold,"
            )));
        }
    }
    for (key, value) in &values {
        if !(listed_file(value) || runtime_path(key, value)) {
            return Err(layout_refused(&format!("gateway.toml sets {key}")));
        }
    }
    Ok(())
}

/// Backup and restore cover the default layout only. `daemon.data_dir`, `keys_dir` and
/// `tls_dir` must be their defaults, the databases their default files, `attest.high_water_file`
/// the default marks file (never archived, never replaced by a restore), and every other path
/// in `fortd.toml`, with its placeholders expanded, must be a file the archive holds, or a
/// runtime location (a socket or the run directory, under `/run` or `/var/run`). Nor may fortd's unit environment
/// relocate a path, nor the gateway's storage move ([`check_gateway`]). Refused before anything
/// is written.
pub(crate) fn check_default_store(ctx: &UpCtx<'_>) -> Result<(), BackupError> {
    let path = ctx.layout.path("/etc/fort/fortd.toml");
    check_fortd_toml(&std::fs::read_to_string(&path).map_err(io_err(&path))?)?;
    check_unit_settings(ctx, "fortd.service", &FORTD_ARGS)?;
    check_unit_env(ctx)?;
    check_gateway(ctx)
}

/// The same path rules for the `fortd.toml` an archive holds, before restore places anything:
/// an older archive whose config moved a file (the relay's marks, say) into the archive cannot
/// bring that file back.
pub(crate) fn check_archived_config(path: &Path) -> Result<(), BackupError> {
    check_fortd_toml(&std::fs::read_to_string(path).map_err(io_err(path))?)
}

/// `fortd.toml`'s path settings: see [`check_default_store`].
fn check_fortd_toml(text: &str) -> Result<(), BackupError> {
    let cfg: toml::Value = text
        .parse::<toml::Table>()
        .map(toml::Value::Table)
        .map_err(|_| BackupError::Refused("/etc/fort/fortd.toml does not parse".into()))?;
    let exact: [(&str, &[&str]); 7] = [
        ("daemon.data_dir", &["/var/lib/fort"]),
        (
            "daemon.keys_dir",
            &["/var/lib/fort/keys", "${data_dir}/keys"],
        ),
        ("daemon.tls_dir", &["/var/lib/fort/tls", "${data_dir}/tls"]),
        ("store.state_db", &["${data_dir}/state.db", STATE_DB]),
        ("store.ledger_db", &["${data_dir}/ledger.db", LEDGER_DB]),
        // fortd's own pre-migration copies, which a backup does not hold.
        (
            "store.backups_dir",
            &["${data_dir}/backups", "/var/lib/fort/backups"],
        ),
        // The relay's clock marks (TLH-006): runtime state a backup never holds, so a restore
        // cannot lower them. Only the default file is supported: a file the archive does hold
        // could be replaced by an older one.
        (
            "attest.high_water_file",
            &["${data_dir}/relay-high-water", RELAY_MARKS],
        ),
    ];
    let mut values = Vec::new();
    path_values("", &cfg, &mut values);
    let run_dir = values
        .iter()
        .find(|(k, _)| k == "daemon.run_dir")
        .map_or("/run/fort", |(_, v)| v.as_str())
        .to_owned();
    let expand = |v: &str| {
        v.replace("${data_dir}", "/var/lib/fort")
            .replace("${keys_dir}", "/var/lib/fort/keys")
            .replace("${tls_dir}", "/var/lib/fort/tls")
            .replace("${run_dir}", &run_dir)
    };
    for (key, value) in &values {
        let ok = if let Some((_, ok)) = exact.iter().find(|(k, _)| k == key) {
            ok.contains(&value.as_str())
        } else {
            let p = expand(value);
            listed_file(&p) || runtime_path(key, &p)
        };
        if !ok {
            return Err(layout_refused(&format!("fortd.toml sets {key}")));
        }
    }
    Ok(())
}

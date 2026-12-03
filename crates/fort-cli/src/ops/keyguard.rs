//! What `fort up` refuses before it touches a key (SPA-453): an installed `fortd.toml` that
//! points the keys or the tool-secret KEK anywhere but the default, and the recovery steps for
//! each PKI set that is incomplete or incoherent.

use fort_config::keys;

use super::keys::Layout;
use super::up::UpError;

/// Where fortd's config lives.
const FORTD_TOML: &str = "/etc/fort/fortd.toml";

/// `fort up` manages the default keys directory only. Refuses, before anything changes, an
/// installed `fortd.toml` whose `daemon.keys_dir` or `secrets.kek_path` names anything else, and
/// a file that does not parse. An absent file (a first run) is fine. The merged config fortd
/// loads (with `FORT_*` overrides and drop-ins) is checked by `fort-config` at start-up.
pub(crate) fn check_default_keys_dir(layout: &Layout) -> Result<(), UpError> {
    let path = layout.path(FORTD_TOML);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(UpError::Failed(format!("{FORTD_TOML}: {e}"))),
    };
    let table: toml::Table = text.parse().map_err(|_| {
        UpError::Failed(format!(
            "{FORTD_TOML} does not parse; fort up will not touch keys until it does"
        ))
    })?;
    let get = |section: &str, key: &str| {
        table
            .get(section)
            .and_then(|s| s.get(key))
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
    };
    let data_dir = get("daemon", "data_dir");
    let data_ok = data_dir.as_deref().is_none_or(|d| d == "/var/lib/fort");
    if let Some(dir) = get("daemon", "keys_dir") {
        let ok = dir == keys::KEYS_DIR || (dir == "${data_dir}/keys" && data_ok);
        if !ok {
            return Err(refuse("daemon.keys_dir", &dir, keys::KEYS_DIR));
        }
    }
    if let Some(kek) = get("secrets", "kek_path") {
        let ok = kek == keys::TOOLSECRETS_KEK || kek == "${keys_dir}/toolsecrets.kek";
        if !ok {
            return Err(refuse("secrets.kek_path", &kek, keys::TOOLSECRETS_KEK));
        }
    }
    Ok(())
}

fn refuse(key: &str, value: &str, default: &str) -> UpError {
    UpError::Failed(format!(
        "{key} = {value:?} in {FORTD_TOML}: `fort up` manages {default} only; restore the default"
    ))
}

/// The files and the cost of replacing one PKI set by hand.
struct Recovery {
    files: &'static [&'static str],
    cost: &'static str,
}

/// The recovery for `set` (the names `ensure_pki` puts in its errors). Each row is run against a
/// scratch install by `pki_recovery_steps_work_for_each_set`.
fn recovery(set: &str) -> Option<Recovery> {
    let r = match set {
        "fort-ca" => Recovery {
            files: &[
                keys::CA_KEY,
                keys::CA_CERT,
                keys::API_TLS_CERT,
                keys::API_TLS_KEY,
                keys::GATE_TLS_CERT,
                keys::GATE_TLS_KEY,
            ],
            cost: "This makes a new Fort CA (the leaves go too: certificates signed by the old CA \
                   are refused against a new one), so every CLI user then runs `fort login \
                   --reset-trust`.",
        },
        "api-tls" => Recovery {
            files: &[keys::API_TLS_CERT, keys::API_TLS_KEY],
            cost: "This issues a new API certificate under the same CA; fortd restarts.",
        },
        "mcp-gate-tls" => Recovery {
            files: &[keys::GATE_TLS_CERT, keys::GATE_TLS_KEY],
            cost: "This issues a new gate certificate under the same CA; fortd restarts.",
        },
        "openshell-pki" => Recovery {
            files: &[
                keys::OPENSHELL_CA_CERT,
                keys::OPENSHELL_SERVER_CERT,
                keys::OPENSHELL_SERVER_KEY,
                keys::OPERATOR_CERT,
                keys::OPERATOR_KEY,
            ],
            cost: "This makes a new OpenShell CA; the gateway restarts, which restarts every agent.",
        },
        "gateway-jwt" => Recovery {
            files: &[
                keys::GATEWAY_JWT_SIGNING,
                keys::GATEWAY_JWT_PUBLIC,
                keys::GATEWAY_JWT_KID,
            ],
            cost: "This makes a new extension-JWT key; the gateway and fortd restart.",
        },
        _ => return None,
    };
    Some(r)
}

/// The text of a `PartialPki` or `IncoherentPki` error: the state, and the verified recovery.
pub(crate) fn recovery_text(set: &str, state: &str) -> String {
    let Some(r) = recovery(set) else {
        return format!("the {set} key set is {state}; only `fort up --rotate` can replace it");
    };
    format!(
        "the {set} key set is {state}. To replace it: stop fortd (`systemctl stop fortd`), move \
         {} into /var/backups/fort/manual-<UTC timestamp>/, then run `sudo fort up`. {}",
        r.files.join(", "),
        r.cost
    )
}

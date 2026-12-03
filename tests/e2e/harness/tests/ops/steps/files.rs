//! Files on the host: exactly one operator certificate, and no key of the gateway's CA
//! (OPS-008); config drift detected, reported and repaired (OPS-007).
//!
//! Deviation from the impl-plan row: certificates are parsed with `openssl x509` (the host's
//! OpenSSL), not rcgen's x509-parser, which this test crate does not depend on. Every complete
//! PEM block found must parse, or the step fails: nothing is skipped.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::time::Duration;

use super::der::{spki_algorithm, unreadable_key_oid};
use crate::ctx::Ctx;
use crate::ledger::{self, of_kind};
use crate::support::{self, switch};
use crate::util::{Res, ensure, stdout, with_stdin};

/// Where certificates and keys are looked for: the places Fort and the OpenShell gateway it
/// installs write (design/11 §3's file table and §2's units: config, state and keys, release
/// trees, run-time sockets, backups, the three systemd units with their drop-ins, and root's CLI
/// config), plus the folders `fortd.toml` names for the operator's certificate and key. Nothing
/// else on the host is Fort's: a scan of all of `/opt` or `/home` read the runner image's own
/// test certificates (release dry run 45816219693: an Ansible module, Go's `crypto/x509` tests).
/// Inside these the check is as strict as before: every certificate found must parse.
pub const ROOTS: [&str; 15] = [
    "/etc/fort",
    "/etc/openshell",
    "/var/lib/fort",
    "/var/lib/openshell",
    "/opt/fort",
    "/opt/openshell",
    "/run/fort",
    "/var/backups/fort",
    "/etc/systemd/system/fortd.service",
    "/etc/systemd/system/fortd.service.d",
    "/etc/systemd/system/openshell-gateway.service",
    "/etc/systemd/system/openshell-gateway.service.d",
    "/etc/systemd/system/fort-firewall.service",
    "/etc/systemd/system/fort-firewall.service.d",
    "/root/.config/fort",
];
const CA: &str = "/etc/openshell/tls/ca.pem";
const FORTD_TOML: &str = "/etc/fort/fortd.toml";
/// `fort-config`'s defaults for the two keys the operator certificate's path is made of.
const DEFAULT_KEYS_DIR: &str = "/var/lib/fort/keys";
const DEFAULT_CLIENT_CERT: &str = "${keys_dir}/openshell-operator.pem";
const DEFAULT_CLIENT_KEY: &str = "${keys_dir}/openshell-operator.key";
/// A private key in OpenSSH's own format (host keys under `/etc/ssh`): `openssl pkey` cannot read
/// it, and the gateway's CA key, which `fort up` writes as PKCS#8, never has it.
const OPENSSH_KEY: &str = "OPENSSH PRIVATE KEY";

/// [`ROOTS`] and the folders holding `extra` (the operator's certificate and key, wherever
/// `fortd.toml` puts them) that no root already covers: the default `/var/lib/fort/keys` is inside
/// `/var/lib/fort`, so it adds nothing.
pub fn scan_roots(extra: &[&str]) -> Vec<String> {
    let mut roots: Vec<String> = ROOTS.iter().map(|r| (*r).to_owned()).collect();
    for file in extra {
        let dir = Path::new(file)
            .parent()
            .map(|d| d.to_string_lossy().into_owned());
        let covered = |d: &String| roots.iter().any(|r| Path::new(d).starts_with(r));
        if let Some(dir) = dir.filter(|d| !d.is_empty() && !covered(d)) {
            roots.push(dir);
        }
    }
    roots
}

/// The regular files under `roots` smaller than 1 MiB that contain `marker`, each once (by its
/// canonical path, so overlapping roots or a link to a file under another root count it once). A
/// root that does not exist holds nothing (the drop-in folders usually don't). The bound is
/// `-size -1024k`: `find` rounds a size up to the unit, so `-size -1M` matches only empty files
/// (the first live run found no certificate at all).
pub fn files_with(marker: &str, roots: &[String]) -> Res<Vec<String>> {
    let quoted: Vec<String> = roots.iter().map(|r| format!("'{r}'")).collect();
    let cmd = format!(
        "find {} -type f -size -1024k -print0 2>/dev/null | xargs -0 -r grep -l -- '{marker}' 2>/dev/null || true",
        quoted.join(" ")
    );
    let mut seen = std::collections::BTreeSet::new();
    Ok(stdout("bash", &["-c", &cmd])?
        .lines()
        .filter(|f| seen.insert(std::fs::canonicalize(f).unwrap_or_else(|_| f.into())))
        .map(str::to_owned)
        .collect())
}

/// Every complete PEM block in `text` whose label ends with `label` (`CERTIFICATE`,
/// `PRIVATE KEY`): its label and the block, from its `BEGIN` line to its `END` line. A mention of
/// the marker that is not a block (a string in a script) is not one.
pub fn pem_blocks(text: &str, label: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut open: Option<(String, Vec<&str>)> = None;
    for line in text.lines().map(str::trim) {
        let begin = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"));
        if let Some(l) = begin.filter(|l| l.ends_with(label)) {
            open = Some((l.to_owned(), vec![line]));
            continue;
        }
        if let Some((l, lines)) = open.as_mut() {
            lines.push(line);
            if line == format!("-----END {l}-----") {
                out.push((l.clone(), lines.join("\n") + "\n"));
                open = None;
            }
        }
    }
    out
}

/// The DER inside a PEM block: its body lines, base64-decoded by `openssl base64`.
fn pem_der(pem: &str) -> Res<Vec<u8>> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let out = with_stdin(
        &["openssl", "base64", "-d", "-A"].map(str::to_owned),
        body.as_bytes(),
    )?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err("a PEM body that is not base64".to_owned())
    }
}

/// `openssl <args>` reading `pem` on stdin; its stdout, or `None` if it fails.
fn openssl(args: &[&str], pem: &str) -> Res<Option<String>> {
    let mut command = vec!["openssl".to_owned()];
    command.extend(args.iter().map(|a| (*a).to_owned()));
    let out = with_stdin(&command, pem.as_bytes())?;
    Ok(out
        .status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned()))
}

fn read_lossy(file: &str) -> Res<String> {
    Ok(
        String::from_utf8_lossy(&std::fs::read(file).map_err(|e| format!("{file}: {e}"))?)
            .into_owned(),
    )
}

/// Every certificate in a file: its subject, and whether it chains to the gateway's CA. A block
/// that does not parse fails the step.
pub fn certs_in(file: &str) -> Res<Vec<(String, bool)>> {
    let mut out = Vec::new();
    for (_, block) in pem_blocks(&read_lossy(file)?, "CERTIFICATE") {
        let subject = openssl(
            &["x509", "-noout", "-subject", "-nameopt", "RFC2253"],
            &block,
        )?
        .ok_or_else(|| format!("{file} holds a certificate openssl cannot parse"))?;
        let chains = openssl(&["verify", "-CAfile", CA], &block)?.is_some();
        out.push((subject, chains));
    }
    Ok(out)
}

/// The path `fortd.toml` gives `openshell.<key>` (`client_cert` or `client_key`), with
/// `${keys_dir}` as `daemon.keys_dir`, each `fort-config`'s default when the file leaves it out.
fn openshell_path(toml: &str, key: &str, default: &str) -> String {
    let (mut section, mut keys_dir, mut path) = (String::new(), None, None);
    for line in toml.lines().map(str::trim) {
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            s.trim().clone_into(&mut section);
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let value = v.trim().trim_matches('"').to_owned();
        match (section.as_str(), k.trim()) {
            ("daemon", "keys_dir") => keys_dir = Some(value),
            ("openshell", name) if name == key => path = Some(value),
            _ => {}
        }
    }
    path.unwrap_or_else(|| default.to_owned()).replace(
        "${keys_dir}",
        keys_dir.as_deref().unwrap_or(DEFAULT_KEYS_DIR),
    )
}

/// The operator certificate `fortd.toml` names (`openshell.client_cert`).
pub fn operator_cert(toml: &str) -> String {
    openshell_path(toml, "client_cert", DEFAULT_CLIENT_CERT)
}

/// The operator's private key `fortd.toml` names (`openshell.client_key`).
pub fn operator_key(toml: &str) -> String {
    openshell_path(toml, "client_key", DEFAULT_CLIENT_KEY)
}

/// `ops_008_one_operator_cert`.
pub fn ops_008_one_operator_cert(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-008
    let toml = read_lossy(FORTD_TOML)?;
    let (named, named_key) = (operator_cert(&toml), operator_key(&toml));
    let (mut operators, mut seen) = (Vec::new(), Vec::new());
    let roots = scan_roots(&[&named, &named_key]);
    let files = files_with("BEGIN CERTIFICATE", &roots)?;
    for file in &files {
        for (subject, chains) in certs_in(file)? {
            if subject.contains("OU=operator") {
                seen.push(format!("{file} (chains to the CA: {chains})"));
                if chains {
                    operators.push(file.clone());
                }
            }
        }
    }
    // Positive: the one operator certificate is the one fortd.toml names.
    ensure(
        operators == [named.clone()],
        format!(
            "operator certificates: {operators:?}, want only {named}; {} files hold a certificate, operator subjects seen: {seen:?}",
            files.len()
        ),
    )?;
    let ca_key = stdout("openssl", &["x509", "-in", CA, "-pubkey", "-noout"])?;
    let ca_key = ca_key.trim();
    let ca_oid = spki_algorithm(&pem_der(ca_key)?).ok_or("the CA's public key has no algorithm")?;
    let mut unreadable = Vec::new();
    let key_files = files_with("PRIVATE KEY", &roots)?;
    // Positive: the scan sees the operator's own private key, the file beside its certificate, so
    // an empty scan cannot pass "no file holds the CA's key".
    ensure(
        key_files.contains(&named_key),
        format!(
            "the private-key scan did not find the operator's own key {named_key}: {} files hold a private key",
            key_files.len()
        ),
    )?;
    for file in key_files {
        for (label, block) in pem_blocks(&read_lossy(&file)?, "PRIVATE KEY") {
            if label == OPENSSH_KEY {
                continue;
            }
            let Some(public) = openssl(&["pkey", "-pubout", "-passin", "pass:"], &block)? else {
                // OpenShell's JWT signing key is an Ed25519 PKCS#8 v2 key, which the VM's OpenSSL
                // rejects: it may pass only as a different kind of key than the CA's (see `der`).
                let oid = unreadable_key_oid(&label, &pem_der(&block).unwrap_or_default(), &ca_oid)
                    .map_err(|why| format!("{file} holds a {label} openssl cannot read: {why}"))?;
                unreadable.push(format!("{file}: {oid}"));
                continue;
            };
            ensure(
                public != ca_key,
                format!("{file} is the gateway CA's private key"),
            )?;
        }
    }
    // The keys that passed without being read, with the algorithm that cleared each (no key bytes).
    ctx.notes
        .insert("unreadable_keys_passed".to_owned(), unreadable.join("; "));
    Ok(())
}

fn d07(ctx: &Ctx) -> Res<(String, String)> {
    support::check(&support::doctor(ctx)?.1, "D07")
}

/// Whether a file owned by `uid`/`gid` with `mode` is out of reach of fortd, which runs as the user
/// `fort` whose groups are `fort_gids` (`id -G fort`: its own and the unit's supplementary ones):
/// root-owned, no access for others, and a group that is none of fort's (or has no access).
/// An empty or unreadable list is not "out of reach".
pub fn unreadable_by_fortd(uid: u32, gid: u32, mode: u32, fort_gids: &str) -> bool {
    let gids: Vec<Option<u32>> = fort_gids
        .split_whitespace()
        .map(|g| g.parse().ok())
        .collect();
    uid == 0
        && mode.trailing_zeros() >= 3
        && !gids.is_empty()
        && !gids.contains(&None)
        && (mode & 0o070 == 0 || !gids.contains(&Some(gid)))
}

/// `ops_007_drift`. The derived-supervisor switch is itself a drift of `gateway.toml`, which
/// would make every D07 check below hold before its edit, so it is off for the step and on again
/// after it.
pub fn ops_007_drift(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-007
    switch::off(ctx)?;
    ctx.wait_all_ready()?;
    ctx.deliberate_drift.insert(FORTD_TOML.to_owned());
    let mut text = std::fs::read(FORTD_TOML).map_err(|e| e.to_string())?;
    text.extend_from_slice(b"# e2e OPS-007 drift\n");
    std::fs::write(FORTD_TOML, text).map_err(|e| e.to_string())?;
    ledger::wait_for(
        ctx,
        "config_drift for fortd.toml in the system stream",
        Duration::from_mins(1),
        |all| {
            of_kind(all, "config_drift")
                .iter()
                .any(|e| e.stream == "system" && e.payload["path"] == FORTD_TOML)
        },
    )?;
    let (level, detail) = d07(ctx)?;
    ensure(
        level == "fail" && detail.contains("fortd.toml") && !detail.contains("gateway.toml"),
        format!("D07 with only fortd.toml edited: {level} {detail}"),
    )?;
    let gateway = switch::GATEWAY_TOML;
    // `fort up` renders it root:openshell 0640 (fsops `RENDERED`): fortd, which runs as `fort`, can
    // read none of it, so it records no drift for it (D07 and `fort up` check it instead).
    let meta = std::fs::metadata(gateway).map_err(|e| e.to_string())?;
    let fort_gid = stdout("id", &["-G", "fort"])?;
    ensure(
        unreadable_by_fortd(meta.uid(), meta.gid(), meta.mode(), fort_gid.trim()),
        format!(
            "{gateway} could be read by fortd: uid {} gid {} mode {:o} (fort's groups: {})",
            meta.uid(),
            meta.gid(),
            meta.mode() & 0o777,
            fort_gid.trim()
        ),
    )?;
    let mut g = std::fs::read(gateway).map_err(|e| e.to_string())?;
    g.extend_from_slice(b"# e2e OPS-007 drift\n");
    std::fs::write(gateway, g).map_err(|e| e.to_string())?;
    let (level, detail) = d07(ctx)?;
    ensure(
        level == "fail" && detail.contains("gateway.toml"),
        format!("D07 does not name gateway.toml: {level} {detail}"),
    )?;
    let (code, _) = crate::setup::up(ctx, &[])?;
    ensure(code == 0, format!("fort up exited {code}"))?;
    // Positive: both put back, D07 passes (the switch is off here, so `ok`).
    let (level, detail) = d07(ctx)?;
    switch::expect_d07(ctx, &level, &detail)?;
    switch::on(ctx)?;
    ctx.wait_all_ready()?;
    switch::assert_supervisor_image(ctx, "drv")
}

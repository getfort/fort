//! `fort up --rotate` (design/11 §3.5): each target writes new material through a backup and a
//! rename (design/11 §3.4) and returns the follow-ups `up` must run. The automatic renewal of
//! a Fort TLS leaf within 30 days of expiry, called from `ensure_leaves`, replaces the same way.
//!
//! The tool-secret KEK rotates in three resumable steps (owner decision D1 on PR #113): stage
//! `toolsecrets.kek.next`, re-seal every stored secret to it (`up`, M15b), then promote it over
//! `toolsecrets.kek`. [`kek_rotation_state`] reads where a crash left off from the files and the
//! `kek_id`s in the database, and only it can hand out the [`PromoteReady`] proof that
//! [`promote_kek`] consumes. Every step needs a [`Quiesced`] proof that `fortd` is stopped.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use fort_config::keys;
use fort_core::time::TimestampMs;
use rcgen::KeyPair;
use sha2::{Digest, Sha256};

use super::keys::{
    Backup, KeysReport, Layout, OpsError, Owners, commit, ensure_dirs, ensure_ledger, fix_meta,
    hex, io_err, ledger_archive_path, ledger_archived, ledger_pub_text, new_secret, random32,
    read_existing, rename_into, spec, sync_dir, write_new, write_temp,
};
use super::pki::{self, LEAVES, Leaf, PkiInput, key_pair, sign_leaf, with_cert};
use crate::cmd::ops::RotateKey;

/// A Fort TLS leaf with fewer days than this left is renewed (design/11 §3.5).
pub(crate) const RENEW_WITHIN_DAYS: i64 = 30;

/// `fortd`'s admin socket (design/11 §3.3).
const ADMIN_SOCKET: &str = "/run/fort/admin.sock";

/// What `up` must do after a rotation, in the order given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FollowUp {
    /// Restart `fortd`, which reads its keys at start.
    RestartFortd,
    /// Restart the gateway (and with it every agent, design/11 §3.15).
    RestartGateway,
    /// Re-render `/etc/fort/openshell-gateway.env`, which carries the OTLP bearer.
    RerenderGatewayEnv,
    /// Re-seal every tool secret to the staged KEK, then promote it.
    ResealToolSecrets,
    /// Every local token is now invalid; operators re-bootstrap.
    ResetLocalTokens,
}

/// The result of one rotation.
#[derive(Debug, PartialEq, Eq)]
pub struct Rotated {
    /// The files written.
    pub replaced: Vec<PathBuf>,
    /// What `up` must do next.
    pub follow_up: Vec<FollowUp>,
}

/// Rotates `target`. `input.now` also names this run's backup directory.
pub fn rotate(
    target: RotateKey,
    layout: &Layout,
    owners: &Owners,
    input: &PkiInput,
) -> Result<Rotated, OpsError> {
    ensure_dirs(layout, owners)?;
    let backup = Backup {
        layout,
        owner: owners.root,
        run: input.now,
    };
    let (replaced, follow_up) = match target {
        RotateKey::Attest => (
            secret(&backup, owners, keys::ATTEST_KEY)?,
            vec![FollowUp::RestartFortd],
        ),
        RotateKey::SlackAction => (
            secret(&backup, owners, keys::SLACK_ACTION_KEY)?,
            vec![FollowUp::RestartFortd],
        ),
        RotateKey::Pepper => (
            secret(&backup, owners, keys::TOKEN_PEPPER)?,
            vec![FollowUp::ResetLocalTokens, FollowUp::RestartFortd],
        ),
        RotateKey::Otlp => (
            secret(&backup, owners, keys::OTLP_TOKEN)?,
            vec![
                FollowUp::RerenderGatewayEnv,
                FollowUp::RestartFortd,
                FollowUp::RestartGateway,
            ],
        ),
        RotateKey::Ledger => (ledger(&backup, owners)?, vec![FollowUp::RestartFortd]),
        RotateKey::CaLeaves => (
            ca_leaves(&backup, owners, input)?,
            vec![FollowUp::RestartFortd],
        ),
        // fortd loads the JWT public key and the operator certificate at start, so it restarts
        // onto the new material before the gateway does (design/07 §4).
        RotateKey::OpenshellPki => (
            openshell_pki(&backup, owners, input)?,
            vec![FollowUp::RestartFortd, FollowUp::RestartGateway],
        ),
        RotateKey::ToolsecretsKek => {
            let quiesced = ensure_quiesced(layout)?;
            stage_kek(layout, owners, &quiesced)?;
            (
                vec![layout.path(keys::TOOLSECRETS_KEK_NEXT)],
                vec![FollowUp::ResealToolSecrets],
            )
        }
    };
    Ok(Rotated {
        replaced,
        follow_up,
    })
}

fn secret(
    backup: &Backup<'_>,
    owners: &Owners,
    path: &'static str,
) -> Result<Vec<PathBuf>, OpsError> {
    let file = spec(path)?;
    let full = backup.layout.path(path);
    backup.replace(
        &full,
        &new_secret(file.kind)?,
        owners.of(file.owner),
        file.mode,
    )?;
    Ok(vec![full])
}

/// Archives the old `ledger.pub` first, then replaces the seed, then `ledger.pub`, so a crash
/// at any point is completed by the next `ensure_keys`.
fn ledger(backup: &Backup<'_>, owners: &Owners) -> Result<Vec<PathBuf>, OpsError> {
    let layout = backup.layout;
    ensure_ledger(layout, owners, &mut KeysReport::default())?;
    let (seed_spec, pub_spec) = (spec(keys::LEDGER_KEY)?, spec(keys::LEDGER_PUB)?);
    let (seed_path, pub_path) = (layout.path(seed_spec.path), layout.path(pub_spec.path));
    let old_pub = read_existing(&pub_path)?.ok_or(OpsError::IncoherentLedgerKey)?;
    let archive = ledger_archive_path(layout, &old_pub)?;
    if !ledger_archived(layout, &old_pub)? {
        write_new(&archive, &old_pub, owners.of(pub_spec.owner), pub_spec.mode)?;
    }
    let seed = random32()?;
    backup.replace(
        &seed_path,
        &seed[..],
        owners.of(seed_spec.owner),
        seed_spec.mode,
    )?;
    let new_pub = ledger_pub_text(&seed[..])?;
    rename_into(
        &pub_path,
        new_pub.as_bytes(),
        owners.of(pub_spec.owner),
        pub_spec.mode,
    )?;
    Ok(vec![archive, seed_path, pub_path])
}

/// Writes every `(path, bytes)` to a temp file first, then backs each target up and renames
/// its temp file over it. A crash midway leaves a set the next `ensure` refuses as incoherent,
/// and rerunning the rotation replaces all of it.
fn replace_all(
    backup: &Backup<'_>,
    owners: &Owners,
    files: &[(&'static str, &[u8])],
) -> Result<Vec<PathBuf>, OpsError> {
    let mut staged = Vec::new();
    for (path, bytes) in files {
        let file = spec(path)?;
        let full = backup.layout.path(path);
        match write_temp(&full, bytes, owners.of(file.owner), file.mode) {
            Ok(tmp) => staged.push((full, tmp)),
            Err(e) => {
                for (_, tmp) in &staged {
                    let _ = fs::remove_file(tmp);
                }
                return Err(e);
            }
        }
    }
    let mut replaced = Vec::new();
    for (full, tmp) in staged {
        backup.save(&full)?;
        commit(&tmp, &full)?;
        replaced.push(full);
    }
    Ok(replaced)
}

fn ca_leaves(
    backup: &Backup<'_>,
    owners: &Owners,
    input: &PkiInput,
) -> Result<Vec<PathBuf>, OpsError> {
    let (ca_key, ca_cert) = pki::load_fort_ca(backup.layout)?;
    let issued = LEAVES
        .iter()
        .map(|leaf| pki::issue_leaf(leaf, input, &ca_key, &ca_cert))
        .collect::<Result<Vec<_>, _>>()?;
    let mut files: Vec<(&'static str, &[u8])> = Vec::new();
    for (leaf, pair) in LEAVES.iter().zip(&issued) {
        files.push((leaf.key, pair.key.as_bytes()));
        files.push((leaf.cert, pair.cert.as_bytes()));
    }
    replace_all(backup, owners, &files)
}

/// The whole OpenShell set and the JWT key, from a new ephemeral CA.
fn openshell_pki(
    backup: &Backup<'_>,
    owners: &Owners,
    input: &PkiInput,
) -> Result<Vec<PathBuf>, OpsError> {
    let set = pki::issue_openshell_set(input.now)?;
    let jwt = pki::new_jwt()?;
    let mut files: Vec<(&'static str, &[u8])> = set.files().to_vec();
    files.extend(jwt.files());
    replace_all(backup, owners, &files)
}

/// Re-issues an existing, coherent leaf from the Fort CA over its own key when fewer than
/// [`RENEW_WITHIN_DAYS`] days are left (or it has expired). The old certificate is backed up,
/// then replaced. Returns whether it was renewed.
pub(crate) fn renew_leaf(
    layout: &Layout,
    owners: &Owners,
    leaf: &Leaf,
    input: &PkiInput,
    ca: (&KeyPair, &[u8]),
) -> Result<bool, OpsError> {
    let set = leaf.set;
    let cert_path = layout.path(leaf.cert);
    let cert = read_existing(&cert_path)?.ok_or(OpsError::PartialPki { set })?;
    let not_after = with_cert(&cert, |c| Some(c.validity().not_after.timestamp()))
        .ok_or(OpsError::IncoherentPki { set })?;
    let now = input.now.as_millis().div_euclid(1000);
    if not_after.saturating_sub(now) >= RENEW_WITHIN_DAYS * 86_400 {
        return Ok(false);
    }
    let key = read_existing(&layout.path(leaf.key))?
        .and_then(|pem| key_pair(&pem))
        .ok_or(OpsError::IncoherentPki { set })?;
    let renewed = sign_leaf(leaf, input, ca, &key)?;
    let file = spec(leaf.cert)?;
    let backup = Backup {
        layout,
        owner: owners.root,
        run: input.now,
    };
    let ids = owners.of(file.owner);
    backup.replace(&cert_path, renewed.as_bytes(), ids, file.mode)?;
    Ok(true)
}

/// Proof that nothing accepted a connection on `fortd`'s admin socket. Only
/// [`ensure_quiesced`] makes one.
#[derive(Debug)]
pub struct Quiesced(());

/// Refuses ([`OpsError::FortdRunning`]) while something accepts connections on the admin
/// socket. Only a missing socket or a refused connection counts as stopped; any other error
/// refuses too (fail closed).
pub fn ensure_quiesced(layout: &Layout) -> Result<Quiesced, OpsError> {
    let socket = layout.path(ADMIN_SOCKET);
    match UnixStream::connect(&socket) {
        Ok(_) => Err(OpsError::FortdRunning),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            Ok(Quiesced(()))
        }
        Err(e) => Err(io_err(&socket)(e)),
    }
}

/// A KEK's id as sealed rows record it: the first 8 bytes of SHA-256 as hex (design/15 §2.2).
pub fn kek_id(key: &[u8; 32]) -> String {
    hex(Sha256::digest(key).get(..8).unwrap_or_default())
}

/// Reads a 32-byte KEK file; `None` if absent.
fn read_kek(layout: &Layout, path: &'static str) -> Result<Option<String>, OpsError> {
    let full = layout.path(path);
    let Some(bytes) = read_existing(&full)? else {
        return Ok(None);
    };
    let wrong = |_| OpsError::Existing {
        path: full.clone(),
        why: "wrong length or format",
    };
    let key: &[u8; 32] = bytes.as_slice().try_into().map_err(wrong)?;
    Ok(Some(kek_id(key)))
}

/// Stages `toolsecrets.kek.next`: an existing one is reused (a resumed rotation), never
/// overwritten; otherwise a new one is created. Returns its `kek_id`.
pub fn stage_kek(layout: &Layout, owners: &Owners, _: &Quiesced) -> Result<String, OpsError> {
    let current = layout.path(keys::TOOLSECRETS_KEK);
    if read_kek(layout, keys::TOOLSECRETS_KEK)?.is_none() {
        return Err(OpsError::Existing {
            path: current,
            why: "missing; run `fort up` first",
        });
    }
    let file = spec(keys::TOOLSECRETS_KEK)?;
    let next = layout.path(keys::TOOLSECRETS_KEK_NEXT);
    if let Some(id) = read_kek(layout, keys::TOOLSECRETS_KEK_NEXT)? {
        fix_meta(&next, owners.of(file.owner), file.mode)?;
        return Ok(id);
    }
    let key = random32()?;
    write_new(&next, &key[..], owners.of(file.owner), file.mode)?;
    Ok(kek_id(&key))
}

/// Proof that every stored secret is sealed with the staged KEK (or none is stored). Only
/// [`kek_rotation_state`] makes one.
#[derive(Debug, PartialEq, Eq)]
pub struct PromoteReady {
    staged_kek_id: String,
}

impl PromoteReady {
    /// The staged KEK's id this proof was computed for.
    pub fn staged_kek_id(&self) -> &str {
        &self.staged_kek_id
    }
}

/// Where a KEK rotation stands.
#[derive(Debug, PartialEq, Eq)]
pub enum KekState {
    /// No rotation under way.
    Stable,
    /// Staged; every stored secret still uses the current KEK. Re-seal, then promote.
    NeedsReseal,
    /// Every stored secret uses the staged KEK, or none is stored. Promote.
    NeedsPromote(PromoteReady),
    /// Stored ids are mixed or match neither KEK. Refuse and touch nothing.
    Inconsistent,
}

/// The rotation state from the KEK files and the `kek_id`s stored in the database (secrets and
/// relay tokens). With nothing staged, every stored id must be the current KEK's.
pub fn kek_rotation_state(
    layout: &Layout,
    stored: &[String],
    _: &Quiesced,
) -> Result<KekState, OpsError> {
    let current = read_kek(layout, keys::TOOLSECRETS_KEK)?.ok_or_else(|| OpsError::Existing {
        path: layout.path(keys::TOOLSECRETS_KEK),
        why: "missing",
    })?;
    let all = |id: &str| stored.iter().all(|s| s == id);
    let Some(staged) = read_kek(layout, keys::TOOLSECRETS_KEK_NEXT)? else {
        return Ok(if all(&current) {
            KekState::Stable
        } else {
            KekState::Inconsistent
        });
    };
    Ok(if all(&staged) {
        KekState::NeedsPromote(PromoteReady {
            staged_kek_id: staged,
        })
    } else if all(&current) {
        KekState::NeedsReseal
    } else {
        KekState::Inconsistent
    })
}

/// Promotes the staged KEK: re-reads `toolsecrets.kek.next` and refuses ([`OpsError::KekChanged`])
/// unless it is still the key `ready` was computed for, backs `toolsecrets.kek` up, then renames
/// `.next` over it, which also lifts the load barrier (D3). `now` names the backup directory.
/// A failed rename leaves `.next` in place, so the barrier holds and a rerun resumes.
pub fn promote_kek(
    layout: &Layout,
    owners: &Owners,
    _: &Quiesced,
    ready: PromoteReady,
    now: TimestampMs,
) -> Result<(), OpsError> {
    let PromoteReady { staged_kek_id } = ready;
    if read_kek(layout, keys::TOOLSECRETS_KEK_NEXT)?.as_deref() != Some(staged_kek_id.as_str()) {
        return Err(OpsError::KekChanged);
    }
    let file = spec(keys::TOOLSECRETS_KEK)?;
    let (current, next) = (
        layout.path(keys::TOOLSECRETS_KEK),
        layout.path(keys::TOOLSECRETS_KEK_NEXT),
    );
    fix_meta(&next, owners.of(file.owner), file.mode)?;
    let backup = Backup {
        layout,
        owner: owners.root,
        run: now,
    };
    backup.save(&current)?;
    fs::rename(&next, &current).map_err(io_err(&current))?;
    sync_dir(&layout.path(keys::KEYS_DIR))
}

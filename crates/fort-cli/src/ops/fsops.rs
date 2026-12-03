//! The paths `fort up` owns (design/11 §3.3, design/12 §6) as data, and the operations on them:
//! a plan per path (skip, create, update, fix-perms) from the on-disk owner, group and mode, and
//! idempotent apply. Writes are atomic and back the old file up (M15c's `Backup`).

use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::Path;

use fort_config::install_record::INSTALL_RECORD;
use fort_config::keys::{KEY_DIRS, Owner, SLACK_APP_TOKEN, SLACK_BOT_TOKEN};

use super::keys::{
    Backup, Ids, Layout, OpsError, Owners, fix_meta, io_err, read_existing, write_new,
};

/// The user that owns a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum User {
    /// `root`.
    Root,
    /// `fort`, which runs `fortd`.
    Fort,
    /// `openshell`, which runs the gateway.
    Openshell,
}

/// The group that owns a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    /// `root`.
    Root,
    /// `fort`.
    Fort,
    /// `openshell`.
    Openshell,
    /// `fort-icp` (the interceptor sockets).
    FortIcp,
}

impl User {
    /// The user name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Fort => "fort",
            Self::Openshell => "openshell",
        }
    }
}

impl Group {
    /// The group name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Fort => "fort",
            Self::Openshell => "openshell",
            Self::FortIcp => "fort-icp",
        }
    }
}

/// A directory or a regular file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A directory.
    Dir,
    /// A regular file.
    File,
}

/// One path with its design/11 §3.3 owner, group and mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathSpec {
    /// Absolute path.
    pub path: &'static str,
    /// Owner.
    pub user: User,
    /// Group.
    pub group: Group,
    /// Permission bits.
    pub mode: u32,
    /// Directory or file.
    pub kind: Kind,
}

const fn dir(path: &'static str, user: User, group: Group, mode: u32) -> PathSpec {
    PathSpec {
        path,
        user,
        group,
        mode,
        kind: Kind::Dir,
    }
}

const fn file(path: &'static str, user: User, group: Group, mode: u32) -> PathSpec {
    PathSpec {
        path,
        user,
        group,
        mode,
        kind: Kind::File,
    }
}

/// §3.3's directories `fort up` creates, in creation order (parents first). The key
/// directories are M15c's `KEY_DIRS`; `/run/fort` is systemd's and fortd's.
pub const HOST_DIRS: &[PathSpec] = &[
    dir("/etc/fort", User::Root, Group::Fort, 0o751),
    dir("/etc/fort/secrets", User::Fort, Group::Fort, 0o700),
    dir("/etc/openshell", User::Root, Group::Openshell, 0o751),
    dir("/var/lib/fort", User::Fort, Group::Fort, 0o750),
    dir("/var/lib/fort/backups", User::Fort, Group::Fort, 0o700),
    dir(
        "/var/lib/openshell",
        User::Openshell,
        Group::Openshell,
        0o700,
    ),
    dir(
        "/var/lib/openshell/gateway",
        User::Openshell,
        Group::Openshell,
        0o700,
    ),
    dir("/opt/fort", User::Root, Group::Root, 0o755),
    dir("/opt/fort/releases", User::Root, Group::Root, 0o755),
    dir("/opt/openshell", User::Root, Group::Root, 0o755),
    dir("/opt/openshell/releases", User::Root, Group::Root, 0o755),
    dir("/var/backups/fort", User::Root, Group::Root, 0o700),
];

/// §3.3's files `fort up` writes besides keys. M15b2 writes the first four and adds the units.
pub const RENDERED: &[PathSpec] = &[
    file("/etc/fort/fortd.toml", User::Root, Group::Fort, 0o640),
    file(
        "/etc/openshell/gateway.toml",
        User::Root,
        Group::Openshell,
        0o640,
    ),
    file(
        "/etc/fort/openshell-gateway.env",
        User::Root,
        Group::Root,
        0o600,
    ),
    file("/etc/fort/firewall.nft", User::Root, Group::Root, 0o644),
    file(INSTALL_RECORD, User::Root, Group::Fort, 0o640),
];

/// The systemd files S16–S17 write: the three units (root:root 0644, D19) and the drop-in that
/// bounds `systemd-time-wait-sync` (design/11 §3.7.2).
pub const UNITS: &[PathSpec] = &[
    file(FIREWALL_UNIT, User::Root, Group::Root, 0o644),
    file(FORTD_UNIT, User::Root, Group::Root, 0o644),
    file(GATEWAY_UNIT, User::Root, Group::Root, 0o644),
    file(TIME_WAIT_DROPIN, User::Root, Group::Root, 0o644),
];

/// `fort-firewall.service`.
pub const FIREWALL_UNIT: &str = "/etc/systemd/system/fort-firewall.service";
/// `fortd.service`.
pub const FORTD_UNIT: &str = "/etc/systemd/system/fortd.service";
/// `openshell-gateway.service`.
pub const GATEWAY_UNIT: &str = "/etc/systemd/system/openshell-gateway.service";
/// The `systemd-time-wait-sync` drop-in (`TimeoutStartSec=180`).
pub const TIME_WAIT_DROPIN: &str = "/etc/systemd/system/systemd-time-wait-sync.service.d/fort.conf";

/// The Slack token files `fort up` installs when it is given them (SEC-001, SEC-005): `fort`
/// owns them, 0600. They are not in [`RENDERED`]: a secret's hash is not recorded, so replacing
/// a token by hand is not drift.
pub const SLACK_TOKEN_FILES: [PathSpec; 2] = [
    file(SLACK_APP_TOKEN, User::Fort, Group::Fort, 0o600),
    file(SLACK_BOT_TOKEN, User::Fort, Group::Fort, 0o600),
];

/// The step-up client secret `fort up --step-up-client-secret-file` installs (SPA-435; SEC-001,
/// SEC-005): `fort` owns it, 0600. Like the Slack tokens it is not in [`RENDERED`]: a secret's
/// hash is not recorded.
pub const STEP_UP_SECRET: PathSpec = file(
    "/etc/fort/secrets/step_up.client_secret",
    User::Fort,
    Group::Fort,
    0o600,
);

/// `up`'s own run journal of applies still owed (M15b2): root:root 0600, never backed up.
pub const PENDING: PathSpec = file("/var/lib/fort/up.pending", User::Root, Group::Root, 0o600);

/// The user and group of an M15c registry owner (a user and its own group).
pub fn from_owner(owner: Owner) -> (User, Group) {
    match owner {
        Owner::Root => (User::Root, Group::Root),
        Owner::Fort => (User::Fort, Group::Fort),
        Owner::Openshell => (User::Openshell, Group::Openshell),
    }
}

/// Every directory S04 creates: [`HOST_DIRS`], then M15c's `KEY_DIRS`.
pub fn all_dirs() -> Vec<PathSpec> {
    let keys = KEY_DIRS.iter().map(|d| {
        let (user, group) = from_owner(d.owner);
        dir(d.path, user, group, d.mode)
    });
    HOST_DIRS.iter().copied().chain(keys).collect()
}

/// The numeric ids behind the names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostIds {
    /// `root`.
    pub root: Ids,
    /// `fort`.
    pub fort: Ids,
    /// `openshell`.
    pub openshell: Ids,
    /// The `fort-icp` group.
    pub fort_icp_gid: u32,
}

impl HostIds {
    /// The uid of `user` and the gid of `group`.
    pub fn of(&self, user: User, group: Group) -> Ids {
        let uid = match user {
            User::Root => self.root.uid,
            User::Fort => self.fort.uid,
            User::Openshell => self.openshell.uid,
        };
        let gid = match group {
            Group::Root => self.root.gid,
            Group::Fort => self.fort.gid,
            Group::Openshell => self.openshell.gid,
            Group::FortIcp => self.fort_icp_gid,
        };
        Ids { uid, gid }
    }

    /// M15c's owners (each user with its own group).
    pub fn owners(&self) -> Owners {
        Owners {
            fort: self.fort,
            openshell: self.openshell,
            root: self.root,
        }
    }
}

/// What a step does, or would do, to one item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// Already right.
    Skip,
    /// Absent; created.
    Create,
    /// Different contents; replaced (`diff` is `None` for a secret).
    Update {
        /// Removed (`-`) and added (`+`) lines.
        diff: Option<String>,
    },
    /// Right contents, wrong owner, group or mode.
    FixPerms,
    /// A leftover file, removed.
    Remove,
}

impl Change {
    /// The word the plan prints.
    pub fn word(&self) -> &'static str {
        match self {
            Self::Skip => "skip",
            Self::Create => "create",
            Self::Update { .. } => "update",
            Self::FixPerms => "fix-perms",
            Self::Remove => "remove",
        }
    }
}

/// One planned item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Planned {
    /// What it is: an absolute path, or `user fort` and the like.
    pub path: String,
    /// The change.
    pub change: Change,
    /// Owner.
    pub user: User,
    /// Group.
    pub group: Group,
    /// Mode.
    pub mode: u32,
}

fn planned(spec: &PathSpec, change: Change) -> Planned {
    Planned {
        path: spec.path.to_owned(),
        change,
        user: spec.user,
        group: spec.group,
        mode: spec.mode,
    }
}

fn kind_error(path: &Path, spec: &PathSpec) -> OpsError {
    OpsError::Existing {
        path: path.to_path_buf(),
        why: match spec.kind {
            Kind::Dir => "not a directory",
            Kind::File => "not a regular file",
        },
    }
}

/// The on-disk metadata, refusing a path of the wrong kind (a symlink included).
fn meta(path: &Path, spec: &PathSpec) -> Result<Option<fs::Metadata>, OpsError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err(path)(e)),
        Ok(m) => {
            let right = match spec.kind {
                Kind::Dir => m.file_type().is_dir(),
                Kind::File => m.file_type().is_file(),
            };
            if right {
                Ok(Some(m))
            } else {
                Err(kind_error(path, spec))
            }
        }
    }
}

/// `Skip` when uid, gid and mode match; `FixPerms` otherwise, or without ids (users not yet
/// created cannot own anything).
fn drift(m: &fs::Metadata, spec: &PathSpec, ids: Option<&HostIds>) -> Change {
    let Some(ids) = ids else {
        return Change::FixPerms;
    };
    let want = ids.of(spec.user, spec.group);
    if (m.uid(), m.gid(), m.mode() & 0o7777) == (want.uid, want.gid, spec.mode) {
        Change::Skip
    } else {
        Change::FixPerms
    }
}

/// What [`apply_dir`] would do.
pub fn plan_dir(
    layout: &Layout,
    spec: &PathSpec,
    ids: Option<&HostIds>,
) -> Result<Planned, OpsError> {
    let path = layout.path(spec.path);
    let change = match meta(&path, spec)? {
        None => Change::Create,
        Some(m) => drift(&m, spec, ids),
    };
    Ok(planned(spec, change))
}

/// Creates the directory or fixes its owner, group and mode.
pub fn apply_dir(layout: &Layout, spec: &PathSpec, ids: &HostIds) -> Result<Change, OpsError> {
    let path = layout.path(spec.path);
    let want = ids.of(spec.user, spec.group);
    if meta(&path, spec)?.is_none() {
        DirBuilder::new()
            .mode(spec.mode)
            .create(&path)
            .map_err(io_err(&path))?;
        fix_meta(&path, want, spec.mode)?;
        return Ok(Change::Create);
    }
    Ok(if fix_meta(&path, want, spec.mode)? {
        Change::FixPerms
    } else {
        Change::Skip
    })
}

/// Lines only in `old` (`-`) and only in `new` (`+`).
fn line_diff(old: &str, new: &str) -> String {
    let gone = old.lines().filter(|l| !new.lines().any(|n| n == *l));
    let added = new.lines().filter(|l| !old.lines().any(|o| o == *l));
    gone.map(|l| format!("-{l}\n"))
        .chain(added.map(|l| format!("+{l}\n")))
        .collect()
}

/// What writing `bytes` would do (`write_file`).
pub fn plan_file(
    layout: &Layout,
    spec: &PathSpec,
    bytes: &[u8],
    secret: bool,
    ids: Option<&HostIds>,
) -> Result<Planned, OpsError> {
    let path = layout.path(spec.path);
    let change = match meta(&path, spec)? {
        None => Change::Create,
        Some(m) => {
            let old = fs::read(&path).map_err(io_err(&path))?;
            if old == bytes {
                drift(&m, spec, ids)
            } else {
                let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
                Change::Update {
                    diff: (!secret).then(|| line_diff(&text(&old), &text(bytes))),
                }
            }
        }
    };
    Ok(planned(spec, change))
}

/// Writes `bytes`: the same bytes only get their owner and mode fixed (mtime unchanged);
/// different bytes are backed up and replaced atomically; a new file is created.
pub(crate) fn write_file(
    backup: &Backup<'_>,
    layout: &Layout,
    spec: &PathSpec,
    bytes: &[u8],
    ids: &HostIds,
) -> Result<Change, OpsError> {
    let path = layout.path(spec.path);
    let want = ids.of(spec.user, spec.group);
    meta(&path, spec)?;
    match read_existing(&path)? {
        Some(old) if old.as_slice() == bytes => Ok(if fix_meta(&path, want, spec.mode)? {
            Change::FixPerms
        } else {
            Change::Skip
        }),
        Some(_) => {
            backup.replace(&path, bytes, want, spec.mode)?;
            Ok(Change::Update { diff: None })
        }
        None => {
            write_new(&path, bytes, want, spec.mode)?;
            Ok(Change::Create)
        }
    }
}

#[cfg(test)]
#[path = "fsops_tests.rs"]
mod tests;

//! `fort backup create`, `verify` and `restore` on the scripted host (M15e): OPS-015 (a damaged
//! archive restores nothing; a good one restores files, modes and owners and records
//! `restored_from_backup`), the archive's privacy, the verify pre-scan, and restore's journalled
//! revert after a failure at any point.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fake_sys::fake_tar::{Member, read_archive, tamper};
use fake_sys::{FakeSys, Host, Root, with_ctx};
use fort_cli::ops::backup::disk::{Disk, HostDisk};
use fort_cli::ops::backup::journal::{DONE, JOURNAL, Journal, REVERTED, unfinished};
use fort_cli::ops::backup::manifest::{BackupManifest, MANIFEST, OPENSHELL_DB, STATE_DB};
use fort_cli::ops::backup::restore::{EntrySink, RestoreDeps, Restored, restore};
use fort_cli::ops::backup::verify::{Verified, verify_with};
use fort_cli::ops::backup::{BackupError, create, create_with, revert_unfinished};
use fort_cli::ops::fsops::all_dirs;
use fort_cli::ops::sys::{Cmd, Sys as _, bin};
use fort_config::install_record::{FirewallMode, INSTALL_RECORD, InstallRecord, Previous};
use fort_core::ledger_payload::EntryBody;
use fort_store::sqlite::{Db, SqliteDb, SqliteOptions};
use ulid::Ulid;

const FORTD_BIN: &str = "/opt/fort/releases/0.0.0/bin/fortd";
const KEK: &str = "/var/lib/openshell/gateway/credentials/key-encryption-key.bin";
const SECRET: &str = "/etc/fort/secrets/slack.app_token";

/// The pending file and fortd's consumer: `append` lands in `pending` (or, with `claim`, in a
/// claimed batch fortd has not recorded yet).
#[derive(Default)]
struct Sink {
    pending: Mutex<Vec<(EntryBody, Ulid)>>,
    claimed: Mutex<Vec<(EntryBody, Ulid)>>,
    claim: bool,
    fail_append: bool,
    busy: bool,
}

impl EntrySink for Sink {
    fn append(&self, body: EntryBody, id: Ulid) -> Result<(), String> {
        if self.fail_append {
            return Err("pending-system.json: permission denied".into());
        }
        let to = if self.claim {
            &self.claimed
        } else {
            &self.pending
        };
        to.lock().unwrap().push((body, id));
        Ok(())
    }
    fn remove(&self, id: Ulid) -> Result<(), String> {
        self.pending.lock().unwrap().retain(|e| e.1 != id);
        self.claimed.lock().unwrap().retain(|e| e.1 != id);
        Ok(())
    }
    fn pending_empty(&self) -> Result<bool, String> {
        Ok(!self.busy)
    }
}

/// Real filesystems, except: paths under `other` sit on device 99, free space is scripted per
/// device, the `fail_at`-th placement fails, the `crash_at`-th rename panics, and `vanish` is
/// deleted the first time the disk is used with every unit stopped (SQLite checkpointing a
/// `-wal` away as it shuts down); `crash_unlink` panics before the matching unlink.
struct FakeDisk<'a> {
    host: HostDisk<'a>,
    fake: &'a FakeSys,
    other: Option<PathBuf>,
    free: BTreeMap<u64, u64>,
    /// The filesystem type of each device (default `ext4`).
    fstype: BTreeMap<u64, &'static str>,
    /// Runs once, on the first free-space query: what changes between a budget and the copy.
    on_free: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    fail_at: Option<usize>,
    crash_at: Option<usize>,
    places: AtomicUsize,
    renames: AtomicUsize,
    active_on_rename: Mutex<Vec<bool>>,
    guarded_on_rename: Mutex<Vec<bool>>,
    vanish: Mutex<Option<PathBuf>>,
    crash_unlink: Mutex<Option<Unlinked>>,
    /// Each directory sync, with how many renames had happened by then.
    syncs: Mutex<Vec<(usize, PathBuf)>>,
    /// Directory syncs and unlinks through this disk, in order: `sync:<dir>`, `unlink:<file>`.
    events: Mutex<Vec<String>>,
}

/// Whether fortd or the gateway runs (the firewall stays up through a restore by design).
fn services_active(h: &mut Host) -> bool {
    ["fortd.service", "openshell-gateway.service"]
        .iter()
        .any(|u| h.units.get(*u).is_some_and(|x| x.active))
}

/// When an unlink should crash (once).
type Unlinked = Box<dyn Fn(&Path) -> bool + Send>;

impl<'a> FakeDisk<'a> {
    fn new(fake: &'a FakeSys) -> Self {
        Self {
            host: HostDisk { sys: fake },
            fake,
            other: None,
            free: BTreeMap::new(),
            fstype: BTreeMap::new(),
            on_free: Mutex::new(None),
            fail_at: None,
            crash_at: None,
            places: AtomicUsize::new(0),
            renames: AtomicUsize::new(0),
            active_on_rename: Mutex::new(vec![]),
            guarded_on_rename: Mutex::new(vec![]),
            vanish: Mutex::new(None),
            crash_unlink: Mutex::new(None),
            syncs: Mutex::new(vec![]),
            events: Mutex::new(vec![]),
        }
    }

    fn after_stop(&self) {
        let stopped = self.fake.host(|h| !services_active(h));
        if stopped && let Some(p) = self.vanish.lock().unwrap().take() {
            fs::remove_file(p).unwrap();
        }
    }
}

impl Disk for FakeDisk<'_> {
    fn device(&self, path: &Path) -> Result<u64, BackupError> {
        self.after_stop();
        match &self.other {
            Some(o) if path.starts_with(o) => Ok(99),
            _ => self.host.device(path),
        }
    }
    fn free(&self, path: &Path) -> Result<u64, BackupError> {
        if let Some(hook) = self.on_free.lock().unwrap().take() {
            hook();
        }
        let dev = self.device(path)?;
        Ok(self.free.get(&dev).copied().unwrap_or(50 << 30))
    }
    fn fs_type(&self, path: &Path) -> Result<String, BackupError> {
        let dev = self.device(path)?;
        Ok(self.fstype.get(&dev).copied().unwrap_or("ext4").to_owned())
    }
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.after_stop();
        let n = self.renames.fetch_add(1, Ordering::SeqCst);
        assert!(self.crash_at != Some(n), "injected crash");
        let active = self.fake.host(services_active);
        self.active_on_rename.lock().unwrap().push(active);
        let root = self.fake.host(|h| h.root.clone().unwrap());
        self.guarded_on_rename
            .lock()
            .unwrap()
            .push(guarded(&root).iter().all(|g| *g));
        if self.device(from).unwrap() != self.device(to.parent().unwrap()).unwrap() {
            return Err(ErrorKind::CrossesDevices.into());
        }
        fs::rename(from, to)
    }
    fn sync_dir(&self, dir: &Path) -> Result<(), BackupError> {
        let n = self.renames.load(Ordering::SeqCst);
        self.events
            .lock()
            .unwrap()
            .push(format!("sync:{}", dir.display()));
        self.syncs.lock().unwrap().push((n, dir.to_path_buf()));
        self.host.sync_dir(dir)
    }
    fn unlink(&self, path: &Path) -> std::io::Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(format!("unlink:{}", path.display()));
        let mut when = self.crash_unlink.lock().unwrap();
        if when.as_ref().is_some_and(|f| f(path)) {
            when.take();
            drop(when);
            panic!("injected crash before unlinking a copied file");
        }
        fs::remove_file(path)
    }
    fn place(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        if self.fail_at == Some(self.places.fetch_add(1, Ordering::SeqCst)) {
            return Err(std::io::Error::other("injected: no space left"));
        }
        fs::rename(from, to)
    }
}

fn record(fort: &str, openshell: &str, bin_hash: &str) -> InstallRecord {
    InstallRecord {
        fort_version: fort.into(),
        openshell_version: openshell.into(),
        previous: Previous::default(),
        docker0_ip: "172.17.0.1".into(),
        api_addr: "10.0.1.20".into(),
        tools_subnet: "172.30.0.0/24".into(),
        firewall: FirewallMode::Nftables,
        rendered: [
            ("/etc/fort/fortd.toml".to_owned(), "sha256:cfg".to_owned()),
            (FORTD_BIN.to_owned(), format!("sha256:{bin_hash}")),
        ]
        .into(),
        held_packages: vec![],
        time_wait_unit: None,
        overrides: vec![],
        inputs: None,
        updated_at: "2026-11-04T12:00:00.000Z".into(),
    }
}

fn put(root: &Root, abs: &str, bytes: &[u8], mode: u32) {
    let p = root.0.path(abs);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    let _ = fs::remove_file(&p);
    fs::write(&p, bytes).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
}

fn write_record(root: &Root, r: &InstallRecord) {
    put(root, INSTALL_RECORD, r.to_json().unwrap().as_bytes(), 0o640);
}

fn new_db(root: &Root, abs: &str) {
    let p = root.0.path(abs);
    let _ = fs::remove_file(&p);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let db = SqliteDb::open(Db::State, &p, &SqliteOptions::default())
            .await
            .unwrap();
        db.close().await;
    });
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
}

/// An installed host: the §3.3 directories, configs, keys, the record, three databases, the
/// gateway's KEK, unit files, and both services running.
/// The gateway config's storage keys, as `fort up` renders them.
/// The path settings of the `gateway.toml` `fort up` renders (design/11 §3.3).
const GATEWAY_TOML: &[u8] = b"[openshell.gateway]\n\
guest_tls_ca = \"/etc/openshell/tls/ca.pem\"\n\
[openshell.gateway.tls]\n\
cert_path = \"/etc/openshell/tls/server.pem\"\n\
key_path = \"/etc/openshell/tls/server.key\"\n\
client_ca_path = \"/etc/openshell/tls/ca.pem\"\n\
[openshell.gateway.gateway_jwt]\n\
signing_key_path = \"/etc/openshell/jwt/signing.pem\"\n\
public_key_path = \"/etc/openshell/jwt/public.pem\"\n\
kid_path = \"/etc/openshell/jwt/kid\"\n\
[openshell.gateway.credential_storage]\n\
key_encryption_key_path = \"/var/lib/openshell/gateway/credentials/key-encryption-key.bin\"\n";

fn installed() -> (Root, FakeSys) {
    installed_with(&["fort", "openshell"])
}

/// [`installed`] with only the `accounts` of `fort up` S03 (`useradd` creates each one's
/// namesake group in the fake).
fn installed_with(accounts: &[&str]) -> (Root, FakeSys) {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    for name in accounts {
        fake.run(&Cmd::account(bin::USERADD, &[name])).unwrap();
    }
    fake.run(&Cmd::account(bin::GROUPADD, &["fort-icp"]))
        .unwrap();
    for d in all_dirs() {
        let p = root.0.path(d.path);
        fs::create_dir_all(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(d.mode)).unwrap();
    }
    put(&root, "/etc/fort/fortd.toml", b"[api]\nbind = 1\n", 0o640);
    put(&root, SECRET, b"xapp-secret", 0o600);
    put(&root, "/etc/openshell/gateway.toml", GATEWAY_TOML, 0o640);
    put(&root, "/etc/openshell/tls/server.key", b"KEY", 0o600);
    put(&root, "/var/lib/fort/keys/ledger.ed25519", &[7; 32], 0o600);
    put(&root, "/var/lib/fort/tls/api.pem", b"CERT", 0o644);
    put(&root, KEK, &[9; 32], 0o600);
    put(
        &root,
        "/etc/fort/firewall.nft",
        b"table inet fort {}\n",
        0o644,
    );
    for unit in [
        "fortd.service",
        "openshell-gateway.service",
        "fort-firewall.service",
    ] {
        put(
            &root,
            &format!("/etc/systemd/system/{unit}"),
            b"[Unit]\n",
            0o644,
        );
        // The firewall's unit is installed; tests that need it running say so.
        fake.host(|h| h.unit(unit).active = unit != "fort-firewall.service");
    }
    write_record(&root, &record("0.0.7", "0.1.5", "aaaa"));
    for db in [STATE_DB, "/var/lib/fort/ledger.db", OPENSHELL_DB] {
        new_db(&root, db);
    }
    (root, fake)
}

/// The free space every operation leaves: the default `ledger.critical_free_bytes` + 16 MiB.
const HEADROOM: u64 = (256 + 16) << 20;

/// Whether restore's guard drop-in is on fortd and on the gateway.
fn guarded(root: &Path) -> [bool; 2] {
    ["fortd.service", "openshell-gateway.service"].map(|u| {
        root.join(format!("etc/systemd/system/{u}.d/fort-restore.conf"))
            .exists()
    })
}

/// Files by path, with their bytes and mode.
type Tree = BTreeMap<String, (Vec<u8>, u32)>;

/// Every file under `/etc` and `/var/lib`, with its bytes and mode.
fn snapshot(root: &Root) -> Tree {
    let mut out = BTreeMap::new();
    for top in ["etc", "var/lib"] {
        let base = root.0.root.join(top);
        let mut stack = vec![base];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                let m = fs::symlink_metadata(&p).unwrap();
                if m.is_dir() {
                    stack.push(p);
                } else {
                    let key = p.strip_prefix(&root.0.root).unwrap().display().to_string();
                    out.insert(key, (fs::read(&p).unwrap(), m.mode() & 0o7777));
                }
            }
        }
    }
    out
}

fn backup(root: &Root, fake: &FakeSys) -> PathBuf {
    let mut log = Vec::new();
    with_ctx(fake, root, |ctx| create(ctx, None, &mut log)).unwrap()
}

fn verify(
    root: &Root,
    fake: &FakeSys,
    disk: &FakeDisk<'_>,
    f: &Path,
) -> Result<Verified, BackupError> {
    with_ctx(fake, root, |ctx| verify_with(ctx, disk, f))
}

fn run_restore(
    root: &Root,
    fake: &FakeSys,
    disk: &FakeDisk<'_>,
    sink: &Sink,
    f: &Path,
) -> Result<Restored, BackupError> {
    let deps = RestoreDeps {
        sink,
        disk,
        confirm: &|_| true,
    };
    let mut out = Vec::new();
    with_ctx(fake, root, |ctx| restore(ctx, &deps, f, &mut out))
}

/// The commands that stop or start a service, or write an archive.
fn mutating(cmds: &[Cmd]) -> Vec<Cmd> {
    cmds.iter()
        .filter(|c| {
            (c.program == bin::SYSTEMCTL && ["stop", "start", "restart"].contains(&c.first_arg()))
                || (c.program == bin::TAR && c.args.get(1).is_some_and(|a| a == "-cf"))
        })
        .cloned()
        .collect()
}

fn since(fake: &FakeSys, from: usize) -> Vec<Cmd> {
    fake.cmds().into_iter().skip(from).collect()
}

fn manifest_of(archive: &Path) -> BackupManifest {
    let m = read_archive(archive);
    let entry = m
        .iter()
        .find(|m| m.path == format!("./{MANIFEST}"))
        .unwrap();
    BackupManifest::parse(&entry.bytes()).unwrap()
}

fn member<'a>(members: &'a mut [Member], abs: &str) -> &'a mut Member {
    members
        .iter_mut()
        .find(|m| m.path == format!(".{abs}"))
        .unwrap()
}

/// Changes the host after a backup: another config, a removed secret, new databases.
fn change_host(root: &Root) {
    put(root, "/etc/fort/fortd.toml", b"[api]\nbind = 2\n", 0o644);
    fs::remove_file(root.0.path(SECRET)).unwrap();
    put(root, STATE_DB, b"not the archived state", 0o644);
}

fn pre_restore_dirs(root: &Root) -> Vec<PathBuf> {
    let dir = root.0.path("/var/backups/fort");
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("pre-restore-")
        })
        .collect()
}

#[path = "backup/cases.rs"]
mod cases;
#[path = "backup/hardening_cases.rs"]
mod hardening_cases;
#[path = "backup/layout_cases.rs"]
mod layout_cases;
#[path = "backup/recovery_cases.rs"]
mod recovery_cases;
#[path = "backup/relay_marks_cases.rs"]
mod relay_marks_cases;
#[path = "backup/restore_cases.rs"]
mod restore_cases;
#[path = "backup/revert_cases.rs"]
mod revert_cases;

//! The temp install root and the helpers that run `up` against a [`FakeSys`].

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use fort_authn::bootstrap::InvokingUser;
use fort_cli::ops::keys::Layout;
use fort_cli::ops::up::{Connected, DockerSource, StepReport, UpCtx, UpError, UpOptions, up};

use super::{FakeSys, TARBALL};

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A temp install root with the parents a host has (`/etc`, `/var/lib`, `/opt`, `/var/backups`).
pub struct Root(pub Layout);

/// Deliberately no-OIDC installation used by tests of unrelated bootstrap/host behavior.
/// Tests of the real default must use `UpOptions::default()` directly instead.
pub fn bootstrap_options() -> UpOptions {
    UpOptions {
        console: fort_cli::ops::up::ConsoleFlags {
            enable: Some(false),
            ..fort_cli::ops::up::ConsoleFlags::default()
        },
        ..UpOptions::default()
    }
}

impl Root {
    pub fn new() -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("fup{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for p in ["etc", "var/lib", "opt", "var/backups"] {
            fs::create_dir_all(root.join(p)).unwrap();
        }
        Self(Layout::new(root))
    }

    /// Every path under the root, sorted.
    pub fn tree(&self) -> Vec<String> {
        fn walk(dir: &Path, out: &mut Vec<String>) {
            for e in fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                out.push(p.display().to_string());
                if p.is_dir() {
                    walk(&p, out);
                }
            }
        }
        let mut out = vec![];
        walk(&self.0.root, &mut out);
        out.sort();
        out
    }

    pub fn read(&self, abs: &str) -> String {
        fs::read_to_string(self.0.path(abs)).unwrap()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0.root);
    }
}

/// Runs `up` on `fake` under `root`; the result and what it printed.
pub fn run(
    fake: &FakeSys,
    root: &Root,
    opts: &UpOptions,
) -> (Result<Vec<StepReport>, UpError>, String) {
    let mut out = Vec::new();
    let r = with_ctx(fake, root, |ctx| up(ctx, opts, &mut out));
    (r, String::from_utf8(out).unwrap())
}

/// Runs `f` on the `UpCtx` for `fake` under `root`, the way `fort up` builds it.
pub fn with_ctx<T>(fake: &FakeSys, root: &Root, f: impl FnOnce(&UpCtx<'_>) -> T) -> T {
    with_docker(fake, root, &Connected(&fake.1.docker), f)
}

/// [`with_ctx`] with another Docker source.
pub fn with_docker<T>(
    fake: &FakeSys,
    root: &Root,
    docker: &dyn DockerSource,
    f: impl FnOnce(&UpCtx<'_>) -> T,
) -> T {
    fake.host(|h| h.root = Some(root.0.root.clone()));
    let url = fake.1.manifest.openshell.gateway_x86_64.url.clone();
    fake.host(|h| {
        h.downloads
            .entry(url)
            .or_insert_with(|| TARBALL.to_vec())
            .len()
    });
    let (uid, gid) = fake.0.lock().unwrap().me;
    let rt = tokio::runtime::Runtime::new().unwrap();
    let ctx = UpCtx {
        sys: fake,
        layout: root.0.clone(),
        manifest: fake.1.manifest.clone(),
        docker,
        admin: &fake.1.admin,
        wait: &fake.1.wait,
        rt: rt.handle().clone(),
        bin_dir: fake.1.bins.clone(),
        user: Some(InvokingUser {
            uid,
            gid,
            config_dir: fake.1.home.join(".config").join("fort"),
        }),
        doctor: fake,
    };
    f(&ctx)
}

pub fn overrides(ids: &[&str]) -> UpOptions {
    UpOptions {
        overrides: ids.iter().map(|s| (*s).to_owned()).collect(),
        ..bootstrap_options()
    }
}

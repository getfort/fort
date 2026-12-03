//! A fake `tar --zstd` for the backup tests (M15e): `-cf` packs a directory into an opaque JSON
//! list (path, kind, mode, base64 bytes), `-tv` lists it the way GNU tar does, and `-xf` unpacks
//! it. The CLI reads an archive only through `tar`, so no host `tar` or `zstd` is needed.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fort_cli::ops::sys::{Cmd, CmdOutput};
use serde::{Deserialize, Serialize};

/// One archive member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// `./etc/fort/fortd.toml`; `.` for the top.
    pub path: String,
    /// `file`, `dir`, `symlink` or `fifo`.
    pub kind: String,
    pub mode: u32,
    #[serde(default)]
    pub data: String,
    #[serde(default)]
    pub target: String,
}

impl Member {
    pub fn bytes(&self) -> Vec<u8> {
        STANDARD.decode(&self.data).unwrap()
    }
    pub fn set_bytes(&mut self, b: &[u8]) {
        self.data = STANDARD.encode(b);
    }
    pub fn file(path: &str, b: &[u8]) -> Self {
        let mut m = Self {
            path: path.into(),
            kind: "file".into(),
            mode: 0o600,
            data: String::new(),
            target: String::new(),
        };
        m.set_bytes(b);
        m
    }
}

/// What the fake recorded of one `-cf`: the output, its mode and its directory's mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TarWrite {
    pub path: PathBuf,
    pub mode: u32,
    pub dir_mode: u32,
}

pub fn read_archive(path: &Path) -> Vec<Member> {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

pub fn write_archive(path: &Path, members: &[Member]) {
    fs::write(path, serde_json::to_vec(members).unwrap()).unwrap();
}

/// Changes the members of the archive at `path` in place.
pub fn tamper(path: &Path, f: impl FnOnce(&mut Vec<Member>)) {
    let mut m = read_archive(path);
    f(&mut m);
    write_archive(path, &m);
}

fn pack(dir: &Path) -> Vec<Member> {
    let mode = |p: &Path| fs::symlink_metadata(p).unwrap().mode() & 0o7777;
    let mut out = vec![Member {
        path: ".".into(),
        kind: "dir".into(),
        mode: mode(dir),
        data: String::new(),
        target: String::new(),
    }];
    let mut stack = vec![(dir.to_path_buf(), ".".to_owned())];
    while let Some((d, name)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for p in entries {
            let path = format!("{name}/{}", p.file_name().unwrap().to_string_lossy());
            if p.is_dir() {
                out.push(Member {
                    path: path.clone(),
                    kind: "dir".into(),
                    mode: mode(&p),
                    data: String::new(),
                    target: String::new(),
                });
                stack.push((p, path));
            } else {
                let mut m = Member::file(&path, &fs::read(&p).unwrap());
                m.mode = mode(&p);
                out.push(m);
            }
        }
    }
    out
}

fn perms(mode: u32) -> String {
    (0..9)
        .map(|i| {
            let bit = 0o400 >> i;
            if mode & bit == 0 {
                '-'
            } else {
                ['r', 'w', 'x'][i % 3]
            }
        })
        .collect()
}

/// The GNU `tar -tv --numeric-owner --quoting-style=escape` listing.
pub fn listing(members: &[Member]) -> String {
    members
        .iter()
        .map(|m| {
            let (t, size, name) = match m.kind.as_str() {
                "dir" if m.path == "." => ('d', 0, "./".to_owned()),
                "dir" => ('d', 0, format!("{}/", m.path)),
                "symlink" => ('l', 0, format!("{} -> {}", m.path, m.target)),
                "fifo" => ('p', 0, m.path.clone()),
                _ => ('-', m.bytes().len(), m.path.clone()),
            };
            format!(
                "{t}{} 0/0 {size:>15} 2026-11-04 12:00 {name}\n",
                perms(m.mode)
            )
        })
        .collect()
}

fn unpack(members: &[Member], dir: &Path) {
    for m in members {
        let rel = m.path.trim_start_matches("./");
        if m.path == "." || rel.is_empty() {
            continue; // --no-overwrite-dir: the existing top keeps its mode
        }
        let p = dir.join(rel);
        match m.kind.as_str() {
            "dir" => {
                fs::create_dir_all(&p).unwrap();
                fs::set_permissions(&p, fs::Permissions::from_mode(m.mode & !0o022)).unwrap();
            }
            "symlink" => std::os::unix::fs::symlink(&m.target, &p).unwrap(),
            "fifo" => {}
            _ => {
                fs::write(&p, m.bytes()).unwrap();
                fs::set_permissions(&p, fs::Permissions::from_mode(m.mode & !0o022)).unwrap();
            }
        }
    }
}

fn ok(stdout: String) -> CmdOutput {
    CmdOutput {
        status: 0,
        stdout,
        stderr: String::new(),
    }
}

/// Answers one `tar --zstd` call.
pub fn answer(c: &Cmd, writes: &mut Vec<TarWrite>) -> CmdOutput {
    let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["--zstd", "-cf", out, "-C", dir, "."] => {
            let out = Path::new(out);
            let mode = |p: &Path| fs::metadata(p).map_or(0, |m| m.mode() & 0o7777);
            writes.push(TarWrite {
                path: out.to_path_buf(),
                mode: mode(out),
                dir_mode: mode(out.parent().unwrap()),
            });
            // Like GNU tar, writing into an existing file keeps its mode.
            write_archive(out, &pack(Path::new(dir)));
            ok(String::new())
        }
        [
            "--zstd",
            "-tv",
            "--numeric-owner",
            "--quoting-style=escape",
            "-f",
            f,
        ] => ok(listing(&read_archive(Path::new(f)))),
        [
            "--zstd",
            "-xf",
            f,
            "-C",
            dir,
            "--no-same-owner",
            "--no-same-permissions",
            "--no-overwrite-dir",
        ] => {
            unpack(&read_archive(Path::new(f)), Path::new(dir));
            ok(String::new())
        }
        _ => panic!("unscripted tar call {c:?}"),
    }
}

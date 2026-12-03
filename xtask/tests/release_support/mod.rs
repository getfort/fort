//! Fixtures for the release tests: a fixture checkout with its own `EMBEDDED`, throwaway minisign
//! keys and signatures (made here, never real keys), fake ELF binaries, a fixture `dist`, and a fake
//! runner that stands in for `tar`, `minisign`, `sh`, `git` and `gh` (no network, Docker or key).

#![allow(
    dead_code,
    clippy::unnecessary_wraps,
    clippy::match_same_arms,
    clippy::format_collect
)]

use std::cell::RefCell;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use xtask::release::build::Arch;
use xtask::release::exec::{Call, Ran};
use xtask::release::sbom;
use xtask::report::Result;

mod licences;
pub use licences::{LICENCES, licences};

pub const ARCHES: [Arch; 2] = [Arch::X86_64, Arch::Aarch64];

pub const PROBE: &str = "ghcr.io/getfort/fort-probe@sha256:1111111111111111111111111111111111111111111111111111111111111111";

/// A throwaway minisign key: its key id and public-key line. No secret half exists.
#[derive(Clone)]
pub struct Key {
    pub id: [u8; 8],
    pub public: String,
}

pub fn key(seed: u8) -> Key {
    let id = [seed; 8];
    let mut raw = b"Ed".to_vec();
    raw.extend_from_slice(&id);
    raw.extend_from_slice(&[seed.wrapping_add(1); 32]);
    Key {
        id,
        public: STANDARD.encode(raw),
    }
}

/// A `.minisig` by `key` over anything; `algorithm` is `Ed` (legacy) or `ED` (prehashed).
pub fn minisig(key: &Key, algorithm: &str) -> String {
    let mut raw = algorithm.as_bytes().to_vec();
    raw.extend_from_slice(&key.id);
    raw.extend_from_slice(&[7u8; 64]);
    format!(
        "untrusted comment: signature from minisign secret key\n{}\ntrusted comment: fort 0.0.0 abc1234\n{}\n",
        STANDARD.encode(raw),
        STANDARD.encode([9u8; 64])
    )
}

const BASE: &str = include_str!("../../../crates/fort-config/src/manifest.rs");

/// The real `EMBEDDED`, with its probe replaced by [`PROBE`] and its `[signing]` key by `key`.
pub fn manifest(key: &Key) -> String {
    let start = BASE.find("r#\"").unwrap() + 3;
    let end = BASE[start..].find("\"#;").unwrap() + start;
    let mut text = BASE[start..end].to_owned();
    if let Some(at) = text.find("[fort.images]\n") {
        let table_end = at + text[at..].find("\n\n").unwrap() + 2;
        text.replace_range(at..table_end, "");
    }
    if let Some(at) = text.find("[signing]\n") {
        let key_end = at + "[signing]\n".len();
        let line_end = key_end + text[key_end..].find('\n').unwrap() + 1;
        text.replace_range(at..line_end, "");
    }
    write!(
        text,
        "\n[fort.images]\nprobe = \"{PROBE}\"\n\n[signing]\nminisign_pubkey = \"{}\"\n",
        key.public
    )
    .unwrap();
    text
}

/// `manifest.rs` source holding `text` as `EMBEDDED`.
pub fn manifest_rs(text: &str) -> String {
    format!("//! fixture\n\npub const EMBEDDED: &str = r#\"{text}\"#;\n")
}

/// A fixture checkout whose `EMBEDDED` is `text`, plus an `install.sh` template.
pub fn checkout(dir: &Path, text: &str) -> PathBuf {
    let root = dir.join("checkout");
    write(
        &root,
        "crates/fort-config/src/manifest.rs",
        &manifest_rs(text),
    );
    write(&root, "install.sh", INSTALL_TEMPLATE);
    licences(&root);
    root
}

pub const INSTALL_TEMPLATE: &str = "#!/bin/sh\nset -eu\nVERSION=\"__FORT_VERSION__\"\nPUBKEY=\"__FORT_PUBKEY__\"\nBASE=\"__FORT_BASE_URL__\"\necho \"$VERSION $PUBKEY $BASE\"\n";

/// A fake static ELF64 for `machine` (62 or 183), carrying `payload`.
pub fn elf(machine: u16, interp: bool, needed: usize, payload: &[u8]) -> Vec<u8> {
    let phnum: u16 = 2;
    let ph_off = 64usize;
    let data_off = ph_off + 56 * usize::from(phnum);
    let mut dynamic = Vec::new();
    for _ in 0..needed {
        dynamic.extend_from_slice(&1i64.to_le_bytes());
        dynamic.extend_from_slice(&1u64.to_le_bytes());
    }
    dynamic.extend_from_slice(&[0u8; 16]);
    let mut out = vec![0u8; data_off];
    out[..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[6] = 1;
    out[16..18].copy_from_slice(&2u16.to_le_bytes());
    out[18..20].copy_from_slice(&machine.to_le_bytes());
    out[32..40].copy_from_slice(&(ph_off as u64).to_le_bytes());
    out[54..56].copy_from_slice(&56u16.to_le_bytes());
    out[56..58].copy_from_slice(&phnum.to_le_bytes());
    let header = |out: &mut Vec<u8>, at: usize, kind: u32, off: usize, len: usize| {
        out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
        out[at + 8..at + 16].copy_from_slice(&(off as u64).to_le_bytes());
        out[at + 32..at + 40].copy_from_slice(&(len as u64).to_le_bytes());
    };
    let interp_kind = if interp { 3 } else { 1 };
    header(&mut out, ph_off, 2, data_off, dynamic.len());
    header(&mut out, ph_off + 56, interp_kind, data_off, 0);
    out.extend_from_slice(&dynamic);
    out.extend_from_slice(payload);
    out
}

pub fn machine(arch: Arch) -> u16 {
    match arch {
        Arch::X86_64 => 62,
        Arch::Aarch64 => 183,
    }
}

/// A fixture `dist/<arch>` as `release build` leaves it, embedding `text`.
pub fn dist(dir: &Path, text: &str) -> PathBuf {
    let dist = dir.join("dist");
    for arch in ARCHES {
        let d = dist.join(arch.name());
        let bin = elf(machine(arch), false, 0, text.as_bytes());
        for name in ["fort", "fortd"] {
            fs::create_dir_all(&d).unwrap();
            xtask::release::build::write_executable(&d.join(name), &bin).unwrap();
        }
        write(&d, "release.toml", text);
        for (file, text) in LICENCES {
            write(&d, file, text);
        }
        write(
            &d,
            "THIRD-PARTY-NOTICES.txt",
            "serde 1.0.228 MIT OR Apache-2.0\n",
        );
        let sbom = sbom::render(
            &sbom_meta(),
            &[],
            &xtask::release::manifest::read(text).unwrap(),
            arch,
        )
        .unwrap();
        write(&d, &format!("sbom-0.0.0-{}.cdx.json", arch.name()), &sbom);
    }
    gates(&dist, text, false);
    dist
}

/// Every suite's accepted e2e gate for `text`, one holding Vertex back when `vertex`.
pub fn gates(dist: &Path, text: &str, vertex: bool) {
    let sha = |bytes: &[u8]| xtask::release::sums::sha256_hex(bytes);
    let toml = sha(text.as_bytes());
    for suite in xtask::release::workflow::SUITES {
        for arch in ARCHES {
            let held = vertex && suite == "enforcement";
            let bin = |b: &str| sha(&fs::read(dist.join(arch.name()).join(b)).unwrap());
            let gate = format!(
                "{{\"suite\":\"{suite}\",\"arch\":\"{}\",\"vertex_blocked\":{held},\"release_toml_sha256\":\"{toml}\",\"fort_sha256\":\"{}\",\"fortd_sha256\":\"{}\"}}",
                arch.name(),
                bin("fort"),
                bin("fortd")
            );
            write(dist, &format!("gates/{suite}-{}.json", arch.name()), &gate);
        }
    }
}

/// The facts a fixture SBOM is rendered with.
pub fn sbom_meta() -> sbom::Meta {
    sbom::Meta {
        fort_version: "0.0.0".to_owned(),
        license: "Apache-2.0".to_owned(),
        commit: "abc1234".to_owned(),
        rustc: "rustc 1.95.0".to_owned(),
        target: "x86_64-unknown-linux-musl".to_owned(),
        epoch: 1_700_000_000,
    }
}

/// Records every call; answers like the real tools would on a good release.
#[derive(Default)]
pub struct Fake {
    pub calls: RefCell<Vec<Call>>,
    /// `minisign -V` passes only when the signature's key id is this one.
    pub signer: RefCell<Option<[u8; 8]>>,
    /// The tags on the checkout's `HEAD` commit, for `git rev-parse refs/tags/<tag>`.
    pub at_tags: RefCell<Vec<String>>,
    /// The folder `gh release download` copies from.
    pub draft: RefCell<Option<PathBuf>>,
    /// `origin/main`'s `manifest.rs`, for `git show`; `None` fails like a missing ref.
    pub main: RefCell<Option<String>>,
    /// The tag's commit is not on main (`git merge-base --is-ancestor` exits 1, silently).
    pub off_main: RefCell<bool>,
    /// `git status --porcelain` reports a change.
    pub dirty: RefCell<bool>,
    /// The successful release run on the tag's commit: its `SHA256SUMS` and `gates/`
    /// ([`run_folder`]); `None` when there is none.
    pub run: RefCell<Option<PathBuf>>,
}

/// A release run's artefacts: `out`'s `SHA256SUMS` and `dist`'s gate records.
pub fn run_folder(dir: &Path, out: &Path, dist: &Path) -> PathBuf {
    let run = dir.join("run");
    fs::create_dir_all(run.join("gates")).unwrap();
    fs::copy(out.join("SHA256SUMS"), run.join("SHA256SUMS")).unwrap();
    for entry in fs::read_dir(dist.join("gates")).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), run.join("gates").join(entry.file_name())).unwrap();
    }
    run
}

impl Fake {
    pub fn programs(&self) -> Vec<String> {
        self.calls
            .borrow()
            .iter()
            .map(|c| c.program.clone())
            .collect()
    }

    /// The calls of the trust checks: `origin/main`, the working tree, and the release run.
    fn trust_call(&self, program: &str, a: &[&str]) -> Option<Ran> {
        Some(match program {
            "git" if a.contains(&"show") => match self.main.borrow().as_ref() {
                Some(text) => Ran::ok(text.clone()),
                None => Ran::failed("fatal: invalid object name"),
            },
            "git" if a.contains(&"merge-base") => {
                if *self.off_main.borrow() {
                    Ran::failed("")
                } else {
                    Ran::ok("")
                }
            }
            "git" if a.contains(&"status") => Ran::ok(if *self.dirty.borrow() {
                " M crates/x.rs\n"
            } else {
                ""
            }),
            "gh" if a.contains(&"run") && a.contains(&"list") => match self.run.borrow().as_ref() {
                // One run per tag on the commit, and a newer one of another tag (a probe).
                Some(_) => {
                    let tags = self.at_tags.borrow();
                    let rows: Vec<String> = tags
                        .iter()
                        .enumerate()
                        .map(|(i, t)| {
                            format!(
                                r#"{{"databaseId":{},"headSha":"abc1234","headBranch":"{t}"}}"#,
                                7 + i
                            )
                        })
                        .chain([
                            r#"{"databaseId":99,"headSha":"abc1234","headBranch":"probe-1"}"#
                                .to_owned(),
                        ])
                        .collect();
                    Ran::ok(format!("[{}]", rows.join(",")))
                }
                None => Ran::ok("[]"),
            },
            "gh" if a.contains(&"run") && a.contains(&"download") => {
                let run = self.run.borrow().clone().unwrap();
                let to = PathBuf::from(after(a, "-D"));
                if a.contains(&"-n") {
                    fs::create_dir_all(&to).unwrap();
                    fs::copy(run.join("SHA256SUMS"), to.join("SHA256SUMS")).unwrap();
                } else {
                    for entry in fs::read_dir(run.join("gates")).unwrap() {
                        let entry = entry.unwrap();
                        let name = entry.file_name().into_string().unwrap();
                        let folder = to.join(format!("gate-{}", name.trim_end_matches(".json")));
                        fs::create_dir_all(&folder).unwrap();
                        fs::copy(entry.path(), folder.join(&name)).unwrap();
                    }
                }
                Ran::ok("")
            }
            _ => return None,
        })
    }

    pub fn run(&self, call: &Call) -> Result<Ran> {
        self.calls.borrow_mut().push(call.clone());
        let a: Vec<&str> = call.args.iter().map(String::as_str).collect();
        if let Some(ran) = self.trust_call(&call.program, &a) {
            return Ok(ran);
        }
        Ok(match call.program.as_str() {
            "tar" => tar(&a),
            "sh" | "rustup" => Ran::ok(""),
            "git" if a.contains(&"rev-parse") => match a.iter().find_map(|x| tag_of(x)) {
                Some(tag) if self.at_tags.borrow().iter().any(|t| t == tag) => Ran::ok("abc1234\n"),
                Some(_) => Ran::ok("def5678\n"),
                None => Ran::ok("abc1234\n"),
            },
            "git" => Ran::ok("1700000000\n"),
            "minisign" if a.contains(&"-V") => {
                let sig = fs::read_to_string(after(&a, "-x")).unwrap_or_default();
                let line = sig.lines().nth(1).unwrap_or("");
                let raw = STANDARD.decode(line).unwrap_or_default();
                let ok = raw.get(2..10) == self.signer.borrow().as_ref().map(|k| &k[..]);
                if ok {
                    Ran::ok("Signature and comment signature verified\n")
                } else {
                    Ran::failed("Signature verification failed")
                }
            }
            "minisign" => {
                let sums = after(&a, "-m");
                fs::write(format!("{sums}.minisig"), minisig(&key(1), "Ed")).unwrap();
                Ran::ok("")
            }
            "gh" if a.contains(&"download") => {
                let to = PathBuf::from(after(&a, "-D"));
                let from = self.draft.borrow().clone().unwrap();
                for entry in fs::read_dir(from).unwrap() {
                    let entry = entry.unwrap();
                    fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
                }
                Ran::ok("")
            }
            _ => Ran::ok(""),
        })
    }
}

fn after<'a>(args: &[&'a str], flag: &str) -> &'a str {
    let at = args.iter().position(|a| *a == flag).unwrap();
    args[at + 1]
}

/// `ls -l`-style mode of `path` (`-rwxr-xr-x`).
pub fn mode_string(path: &Path) -> String {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = fs::metadata(path).unwrap();
    let bits = meta.permissions().mode();
    let kind = if meta.is_dir() { 'd' } else { '-' };
    let rwx: String = (0..9)
        .map(|i| {
            if bits & (0o400 >> i) == 0 {
                '-'
            } else {
                ['r', 'w', 'x'][i % 3]
            }
        })
        .collect();
    format!("{kind}{rwx}")
}

/// A stand-in for GNU tar: an archive is `<path>\t<mode>\t<hex>` lines (a directory has no hex);
/// `-tvzf` lists them as GNU tar does (mode, owner, size, date, time, name).
fn tar(a: &[&str]) -> Ran {
    if a.contains(&"-cf") {
        let (out, stage, name) = (after(a, "-cf"), after(a, "-C"), a[a.len() - 1]);
        let dir = Path::new(stage).join(name);
        let mut text = format!("{name}/\t{}\t\n", mode_string(&dir));
        let mut names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        for file in names {
            let path = dir.join(&file);
            writeln!(
                text,
                "{name}/{file}\t{}\t{}",
                mode_string(&path),
                hex(&fs::read(&path).unwrap())
            )
            .unwrap();
        }
        fs::write(out, text).unwrap();
        return Ran::ok("");
    }
    let archive = a.iter().find(|x| x.ends_with(".tar.gz")).unwrap();
    let Ok(text) = fs::read_to_string(archive) else {
        return Ran::failed("tar: not an archive");
    };
    let entries: Vec<Vec<&str>> = text
        .lines()
        .map(|l| l.split('\t').collect())
        .filter(|e: &Vec<&str>| e.len() == 3)
        .collect();
    if a.contains(&"-tzf") {
        let names: Vec<&str> = entries.iter().map(|e| e[0]).collect();
        return Ran::ok(names.join("\n") + "\n");
    }
    if a.contains(&"-tvzf") {
        let list: String = entries
            .iter()
            .map(|e| {
                format!(
                    "{} 0/0 {} 2023-11-14 22:13 {}\n",
                    e[1],
                    e[2].len() / 2,
                    e[0]
                )
            })
            .collect();
        return Ran::ok(list);
    }
    let dest = Path::new(after(a, "-C"));
    for e in entries {
        if e[0].ends_with('/') {
            fs::create_dir_all(dest.join(e[0])).unwrap();
        } else {
            write_bytes(&dest.join(e[0]), &unhex(e[2]));
        }
    }
    Ran::ok("")
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn write(root: &Path, rel: &str, text: &str) {
    write_bytes(&root.join(rel), text.as_bytes());
}

/// A security run's escape build record (`escape-build.sha256`), which `cargo xtask e2e` writes
/// as it stages the escape build: without one the release gate refuses the run. A run whose
/// steps all ran the shipped fortd needs only a well-formed record.
pub fn security_escape_record(run: &Path, suite: &str) {
    if suite == "security" {
        write(run, "escape-build.sha256", &format!("{}\n", "e".repeat(64)));
    }
}

pub fn write_bytes(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

/// A scratch directory unique to `name`.
pub fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("xtask-release")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// `<tag>` of a `refs/tags/<tag>^{commit}` argument.
fn tag_of(arg: &str) -> Option<&str> {
    arg.strip_prefix("refs/tags/")?.strip_suffix("^{commit}")
}

/// The supervisor image the shipped `release.toml` in `arch` (a `dist/<arch>` folder) pins.
pub fn shipped_supervisor(arch: &Path) -> String {
    let shipped: toml::Table =
        toml::from_str(&std::fs::read_to_string(arch.join("release.toml")).unwrap()).unwrap();
    shipped["openshell"]["images"]["supervisor"]
        .as_str()
        .unwrap()
        .to_owned()
}

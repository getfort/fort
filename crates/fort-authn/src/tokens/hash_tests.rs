//! Creating the pepper (SPA-344): atomic, so a failed or short write never publishes
//! `token.pepper`, and a pepper another creator made first survives.

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

use super::*;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fort-pepper-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// Names in `d` other than `token.pepper`: leftover temp files.
fn leftovers(d: &Path) -> Vec<String> {
    fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n != "token.pepper")
        .collect()
}

fn failing(f: &mut File, b: &[u8]) -> std::io::Result<()> {
    f.write_all(&b[..5])?;
    Err(std::io::Error::other("disk full"))
}

fn short(f: &mut File, b: &[u8]) -> std::io::Result<()> {
    f.write_all(&b[..5])
}

const COMPETITOR: [u8; KEY_LEN] = [7; KEY_LEN];

fn competitor(path: &Path) {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(&COMPETITOR).unwrap();
}

#[test]
fn pepper_partial_write_never_published() {
    for (case, write) in [
        ("failed", failing as fn(&mut File, &[u8]) -> _),
        ("short", short),
    ] {
        let d = dir(case);
        let path = d.join("token.pepper");
        let steps = Steps {
            write,
            before_link: Steps::REAL.before_link,
        };
        assert!(create_with(&path, &steps).is_err(), "{case}");
        assert!(!path.exists(), "{case}: no token.pepper");
        assert!(leftovers(&d).is_empty(), "{case}: {:?}", leftovers(&d));
    }
    // A competing creator links first: its pepper is loaded and left as it is.
    let d = dir("race");
    let path = d.join("token.pepper");
    let steps = Steps {
        write: Steps::REAL.write,
        before_link: competitor,
    };
    let PepperState::Ready(p) = create_with(&path, &steps).unwrap() else {
        panic!("the competitor's pepper is usable");
    };
    assert_eq!(p.id, Pepper::from_key(Zeroizing::new(COMPETITOR)).id);
    assert_eq!(fs::read(&path).unwrap(), COMPETITOR);
    assert!(leftovers(&d).is_empty());
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn bad(path: &Path) {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(b"short").unwrap();
}

#[test]
fn pepper_create_is_atomic() {
    let d = dir("atomic");
    let path = d.join("token.pepper");
    assert!(matches!(create(&path).unwrap(), PepperState::Ready(_)));
    let m = fs::metadata(&path).unwrap();
    assert_eq!((m.len(), m.permissions().mode() & 0o777), (32, 0o600));
    assert!(leftovers(&d).is_empty());
    // An unusable pepper someone else created first disables tokens, logs, and stays put.
    let out = Captured::default();
    let writer = out.clone();
    let _log = tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(move || writer.clone()))
        .set_default();
    let d = dir("bad");
    let path = d.join("token.pepper");
    let steps = Steps {
        write: Steps::REAL.write,
        before_link: bad,
    };
    assert!(matches!(
        create_with(&path, &steps).unwrap(),
        PepperState::Disabled
    ));
    assert_eq!(fs::read(&path).unwrap(), b"short");
    let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    assert_eq!(text.matches("token pepper unusable").count(), 1, "{text}");
}

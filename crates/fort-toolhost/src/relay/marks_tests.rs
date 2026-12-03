// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use super::*;

fn marks(wall_ms: i64, horizon: i64) -> Marks {
    Marks { wall_ms, horizon }
}

fn store(dir: &TempDir) -> Arc<MarkStore> {
    Arc::new(MarkStore::new(dir.file()))
}

#[test]
fn parse_is_exact() {
    assert_eq!(Marks::parse(b"v1 100000 107\n"), Some(marks(100_000, 107)));
    assert_eq!(Marks::parse(b"v1 0 0\n"), Some(marks(0, 0)));
    for bad in [
        &b""[..],
        b"v1 1 2",
        b"v2 1 2\n",
        b"v1 1\n",
        b"v1 1 2 3\n",
        b"v1  1 2\n",
        b"v1 +1 2\n",
        b"v1 01 2\n",
        b"v1 1 2\n\n",
        b"v1 1 x\n",
        b"v1 1 2 \n",
        b"garbage",
        b"v1 99999999999999999999 1\n",
    ] {
        assert_eq!(Marks::parse(bad), None, "{bad:?}");
    }
}

#[test]
fn render_parses_back() {
    let m = marks(-5, i64::MAX);
    assert_eq!(Marks::parse(m.render().as_bytes()), Some(m));
}

#[test]
fn missing_file_is_none() {
    let dir = TempDir::new();
    assert_eq!(store(&dir).load(), Ok(None));
}

#[test]
fn corrupt_files_are_faults() {
    let dir = TempDir::new();
    let s = store(&dir);
    for bytes in [
        &b"garbage"[..],
        b"v9 1 2\n",
        &[b'v'; 65],
        b"v1 1 2\nv1 3 4\n",
    ] {
        std::fs::write(dir.file(), bytes).unwrap();
        assert_eq!(s.load(), Err(Fault::Corrupt), "{bytes:?}");
    }
    std::fs::remove_file(dir.file()).unwrap();
    std::fs::create_dir(dir.file()).unwrap();
    assert_eq!(s.load(), Err(Fault::Corrupt), "a directory");
}

// contract: TLH-006 (the marks are written atomically, 0600, and only ever raised)
#[test]
fn tlh_006_marks_written_atomically() {
    let dir = TempDir::new();
    let s = store(&dir);
    assert_eq!(s.write_blocking(marks(100, 107)), Ok(marks(100, 107)));
    assert_eq!(s.load(), Ok(Some(marks(100, 107))));
    let mode = std::fs::metadata(dir.file()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let tmp = dir.0.join("relay-high-water.tmp");
    assert!(!tmp.exists(), "no temporary file is left");
    // A later write raises each number; a lower one cannot lower either.
    assert_eq!(s.write_blocking(marks(50, 300)), Ok(marks(100, 300)));
    assert_eq!(s.write_blocking(marks(900, 1)), Ok(marks(900, 300)));
    assert_eq!(s.load(), Ok(Some(marks(900, 300))));
}

// contract: TLH-006 (two writers in either order leave the larger of each number)
#[tokio::test]
async fn tlh_006_store_interleaved_writes_keep_max() {
    for newer_first in [true, false] {
        let dir = TempDir::new();
        let s = store(&dir);
        if newer_first {
            // The older value's writer stops before it takes the mutex (and says so); the
            // newer one runs to the end; then the older one is released and finishes.
            let mut pause = s.pause_next_write();
            let old = {
                let s = s.clone();
                tokio::spawn(async move { s.write(marks(100_000, 107)).await })
            };
            (&mut pause.reached).await.unwrap();
            assert_eq!(s.write(marks(200_000, 202)).await, Ok(marks(200_000, 202)));
            pause.go.send(()).unwrap();
            // The late writer reads what the newer one wrote and rewrites that.
            assert_eq!(old.await.unwrap(), Ok(marks(200_000, 202)));
            pause.done.await.unwrap();
        } else {
            assert_eq!(s.write(marks(100_000, 107)).await, Ok(marks(100_000, 107)));
            assert_eq!(s.write(marks(200_000, 202)).await, Ok(marks(200_000, 202)));
        }
        assert_eq!(s.load(), Ok(Some(marks(200_000, 202))), "{newer_first}");
    }
}

#[tokio::test]
async fn write_into_a_missing_directory_fails() {
    let dir = TempDir::new();
    let s = Arc::new(MarkStore::new(dir.0.join("nope").join("marks")));
    assert_eq!(s.write(marks(1, 1)).await, Err(Fault::Write));
    assert!(!dir.0.join("nope").exists());
}

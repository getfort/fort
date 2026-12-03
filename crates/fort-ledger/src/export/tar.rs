//! The export's outputs (design/04 §2.10): a hand-written, deterministic POSIX ustar archive
//! (fixed headers: `mtime=0`, `uid=gid=0`, empty names, `0644` files, `0755` dirs) or a
//! directory of the same paths.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const BLOCK: usize = 512;
/// The longest path a ustar `name` field holds without a `prefix`.
const NAME_MAX: usize = 100;
/// The largest size an 11-digit octal field holds.
const SIZE_MAX: u64 = (1 << 33) - 1;

/// A ustar archive being written. The caller adds entries in byte-wise path order.
pub(crate) struct UstarWriter<W: Write> {
    out: W,
    /// Bytes the current file still owes, and its size (for the padding).
    owed: u64,
    size: u64,
}

impl<W: Write> UstarWriter<W> {
    pub(crate) fn new(out: W) -> Self {
        Self {
            out,
            owed: 0,
            size: 0,
        }
    }

    /// A directory entry (`path` without its trailing `/`).
    pub(crate) fn dir(&mut self, path: &str) -> io::Result<()> {
        self.close_file()?;
        let h = header(&format!("{path}/"), 0, b'5', *b"0000755\0")?;
        self.out.write_all(&h)
    }

    /// Starts a regular file of exactly `size` bytes, written next with [`Self::write`].
    pub(crate) fn file(&mut self, path: &str, size: u64) -> io::Result<()> {
        self.close_file()?;
        let h = header(path, size, b'0', *b"0000644\0")?;
        self.out.write_all(&h)?;
        (self.owed, self.size) = (size, size);
        Ok(())
    }

    /// Bytes of the current file; more than its declared size is an error.
    pub(crate) fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let n = u64::try_from(data.len()).map_err(|_| invalid("write too large"))?;
        self.owed = self
            .owed
            .checked_sub(n)
            .ok_or_else(|| invalid("file longer than its header says"))?;
        self.out.write_all(data)
    }

    /// Ends the archive with two zero blocks and flushes it.
    pub(crate) fn finish(mut self) -> io::Result<()> {
        self.close_file()?;
        self.out.write_all(&[0u8; 2 * BLOCK])?;
        self.out.flush()
    }

    /// Pads the current file to a block; a file shorter than declared is an error.
    fn close_file(&mut self) -> io::Result<()> {
        if self.owed != 0 {
            return Err(invalid("file shorter than its header says"));
        }
        let rem = usize::try_from(self.size % BLOCK as u64).unwrap_or(0);
        if rem != 0 {
            let pad = [0u8; BLOCK];
            self.out.write_all(pad.get(rem..).unwrap_or_default())?;
        }
        self.size = 0;
        Ok(())
    }
}

/// One fixed ustar header.
fn header(path: &str, size: u64, kind: u8, mode: [u8; 8]) -> io::Result<[u8; BLOCK]> {
    if path.len() > NAME_MAX || !path.is_ascii() {
        return Err(invalid("export path too long for a ustar name"));
    }
    if size > SIZE_MAX {
        return Err(invalid("export file too large for ustar"));
    }
    let mut h = [0u8; BLOCK];
    put(&mut h, 0, path.as_bytes());
    put(&mut h, 100, &mode);
    put(&mut h, 108, b"0000000\0");
    put(&mut h, 116, b"0000000\0");
    put(&mut h, 124, format!("{size:011o}\0").as_bytes());
    put(&mut h, 136, b"00000000000\0");
    put(&mut h, 148, b"        ");
    put(&mut h, 156, &[kind]);
    put(&mut h, 257, b"ustar\0");
    put(&mut h, 263, b"00");
    put(&mut h, 329, b"0000000\0");
    put(&mut h, 337, b"0000000\0");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    put(&mut h, 148, format!("{sum:06o}\0 ").as_bytes());
    Ok(h)
}

fn put(h: &mut [u8; BLOCK], at: usize, bytes: &[u8]) {
    if let Some(dst) = h.get_mut(at..at.saturating_add(bytes.len())) {
        dst.copy_from_slice(bytes);
    }
}

fn invalid(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

/// Where the export goes: the archive, or a directory with the same paths.
pub(crate) enum Output<'a> {
    Tar(UstarWriter<&'a mut (dyn Write + Send)>),
    Dir { root: PathBuf, file: Option<File> },
}

impl Output<'_> {
    /// A directory export into `root` (created if missing). Files are created new, never
    /// overwritten.
    pub(crate) fn dir_at(root: &Path) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        Ok(Self::Dir {
            root: root.to_path_buf(),
            file: None,
        })
    }

    pub(crate) fn dir(&mut self, path: &str) -> io::Result<()> {
        match self {
            Self::Tar(t) => t.dir(path),
            Self::Dir { root, file } => {
                synced(file.take())?;
                fs::create_dir(root.join(path))
            }
        }
    }

    pub(crate) fn file(&mut self, path: &str, size: u64) -> io::Result<()> {
        match self {
            Self::Tar(t) => t.file(path, size),
            Self::Dir { root, file } => {
                synced(file.take())?;
                let f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(root.join(path))?;
                *file = Some(f);
                Ok(())
            }
        }
    }

    pub(crate) fn write(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Tar(t) => t.write(data),
            Self::Dir { file: Some(f), .. } => f.write_all(data),
            Self::Dir { file: None, .. } => Err(invalid("no file open")),
        }
    }

    pub(crate) fn finish(self) -> io::Result<()> {
        match self {
            Self::Tar(t) => t.finish(),
            Self::Dir { file, .. } => synced(file),
        }
    }
}

/// Flushes a finished export file to disk.
fn synced(file: Option<File>) -> io::Result<()> {
    file.map_or(Ok(()), |f| f.sync_all())
}

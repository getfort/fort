//! `fort ledger export` (design/04 §2.10, §3.9): `ExportLedger` streams one ustar archive in
//! chunks. `--format tar` writes it to a new file; `--format dir` (the default) unpacks it into
//! a new directory with a reader that accepts only what `fort_ledger::export` writes: regular
//! files and directories under relative, unique names. Anything else, and any error, removes
//! what was written.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Component, Path, PathBuf};

use fort_proto::v1::ExportLedgerRequest;
use serde_json::json;

use super::{ExportFormat, LedgerCmd, client, stream_ids, time};
use crate::client::{Conn, status_error};
use crate::cmd::agent::within_idle;
use crate::cmd::bundle::failed;
use crate::cmd::login::printer;
use crate::{CliError, Ctx, Settings, exit};

const BLOCK: usize = 512;

/// Runs `export`.
pub(super) async fn run(
    c: &LedgerCmd,
    project_id: String,
    conn: &mut Conn,
    s: &Settings,
    ctx: &Ctx,
) -> Result<(), CliError> {
    let LedgerCmd::Export {
        stream,
        agent,
        since,
        until,
        out,
        format,
    } = c
    else {
        return Err(CliError::Internal("not an export"));
    };
    let tar = match format {
        Some(f) => *f == ExportFormat::Tar,
        None => out.extension().is_some_and(|e| e == "tar"),
    };
    let msg = ExportLedgerRequest {
        stream_ids: stream_ids(conn, stream, &agent.iter().collect::<Vec<_>>()).await?,
        from_ts: time(since.as_deref(), ctx)?,
        to_ts: time(until.as_deref(), ctx)?,
        project_id,
    };
    let mut out_guard = Unfinished {
        sink: if tar {
            Sink::File(new_file(out)?, out.clone(), Unpack::check_only())
        } else {
            Sink::Dir(Unpack::new(out)?)
        },
        done: false,
    };
    let written = receive(conn, msg, &mut out_guard.sink).await?;
    out_guard.done = true;
    let kind = if tar { "tar" } else { "dir" };
    let line = format!(
        "exported {written} bytes to {}; verify with `fort ledger verify {} --key @ledger.pub`",
        out.display(),
        out.display()
    );
    let value = json!({"out": out.display().to_string(), "format": kind, "bytes": written});
    printer(s, ctx).line_or_value(&line, &value)
}

/// Reads the stream into `sink`; the byte count.
async fn receive(
    conn: &mut Conn,
    msg: ExportLedgerRequest,
    sink: &mut Sink,
) -> Result<u64, CliError> {
    let mut stream = conn
        .unary(
            msg,
            |ch, r| async move { client(ch).export_ledger(r).await },
        )
        .await?;
    let mut total = 0u64;
    while let Some(m) = within_idle(stream.message())
        .await?
        .map_err(|s| status_error(&s))?
    {
        // No total cap: both formats go straight to disk (a full history is large, design/04
        // §5), and a full disk is a write error that removes the partial export.
        total = total.saturating_add(u64::try_from(m.data.len()).unwrap_or(u64::MAX));
        sink.write(&m.data)?;
    }
    sink.finish()?;
    Ok(total)
}

fn cannot(path: &Path) -> CliError {
    failed(exit::ERROR, format!("cannot write `{}`", path.display()))
}

/// A file created new, mode 0600: never over an existing one.
fn new_file(path: &Path) -> Result<File, CliError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| cannot(path))
}

/// Where the export goes. A tar is also walked by a check-only reader, so it is refused, and
/// removed, exactly when the directory form would be (cut short, a link, `..`).
enum Sink {
    File(File, PathBuf, Unpack),
    Dir(Unpack),
}

impl Sink {
    fn write(&mut self, data: &[u8]) -> Result<(), CliError> {
        match self {
            Self::File(f, path, check) => {
                check.feed(data)?;
                f.write_all(data).map_err(|_| cannot(path))
            }
            Self::Dir(u) => u.feed(data),
        }
    }

    fn finish(&mut self) -> Result<(), CliError> {
        match self {
            Self::File(f, path, check) => {
                check.finish()?;
                f.sync_all().map_err(|_| cannot(path))
            }
            Self::Dir(u) => u.finish(),
        }
    }

    /// Removes what was written.
    fn discard(&self) {
        let _ = match self {
            Self::File(_, path, _) => std::fs::remove_file(path),
            Self::Dir(u) => u.root.as_ref().map_or(Ok(()), std::fs::remove_dir_all),
        };
    }
}

/// Output being written: removed on drop unless the export finished, so an error or Ctrl-C
/// (which drops the command) never leaves a partial export at the path.
struct Unfinished {
    sink: Sink,
    done: bool,
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        if !self.done {
            self.sink.discard();
        }
    }
}

/// Where the reader is in the archive.
enum At {
    Header,
    /// Inside a file: bytes of data left, then padding to the block.
    File {
        left: u64,
        pad: usize,
    },
    /// Past the end-of-archive block.
    End,
}

/// A minimal ustar reader writing under `root`, or only checking with no root.
struct Unpack {
    root: Option<PathBuf>,
    buf: Vec<u8>,
    at: At,
    file: Option<File>,
    names: HashSet<String>,
}

fn bad(why: &str) -> CliError {
    failed(
        exit::ERROR,
        format!("the export is not a valid archive: {why}"),
    )
}

impl Unpack {
    /// A new directory, mode 0700.
    fn new(root: &Path) -> Result<Self, CliError> {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(root)
            .map_err(|_| cannot(root))?;
        Ok(Self {
            root: Some(root.to_path_buf()),
            ..Self::check_only()
        })
    }

    /// A reader that writes nothing (the tar format's check).
    fn check_only() -> Self {
        Self {
            root: None,
            buf: Vec::new(),
            at: At::Header,
            file: None,
            names: HashSet::new(),
        }
    }

    fn feed(&mut self, data: &[u8]) -> Result<(), CliError> {
        self.buf.extend_from_slice(data);
        let mut used = 0;
        loop {
            let rest = self.buf.get(used..).unwrap_or_default();
            match &mut self.at {
                At::End => break,
                At::Header => {
                    let Some(block) = rest.get(..BLOCK) else {
                        break;
                    };
                    let block = block.to_vec();
                    used += BLOCK;
                    self.header(&block)?;
                }
                At::File { left, pad } => {
                    if *left == 0 {
                        let Some(skip) = rest.get(..*pad) else { break };
                        used += skip.len();
                        self.at = At::Header;
                        self.file = None;
                        continue;
                    }
                    if rest.is_empty() {
                        break;
                    }
                    let n = rest.len().min(usize::try_from(*left).unwrap_or(usize::MAX));
                    let chunk = rest.get(..n).unwrap_or_default();
                    *left -= u64::try_from(n).unwrap_or(u64::MAX);
                    used += n;
                    if let (Some(f), Some(root)) = (self.file.as_mut(), self.root.as_ref()) {
                        f.write_all(chunk).map_err(|_| cannot(root))?;
                    }
                }
            }
        }
        self.buf.drain(..used.min(self.buf.len()));
        Ok(())
    }

    fn header(&mut self, h: &[u8]) -> Result<(), CliError> {
        if h.iter().all(|b| *b == 0) {
            self.at = At::End;
            return Ok(());
        }
        if h.get(257..262) != Some(b"ustar".as_slice()) {
            return Err(bad("not ustar"));
        }
        let stored = octal(h.get(148..156).unwrap_or_default()).ok_or_else(|| bad("checksum"))?;
        let sum: u64 = h
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u64::from(*b)
                }
            })
            .sum();
        if sum != stored {
            return Err(bad("checksum"));
        }
        let name = entry_name(h)?;
        let size = octal(h.get(124..136).unwrap_or_default()).ok_or_else(|| bad("size"))?;
        if !self.names.insert(name.clone()) {
            return Err(bad("a name repeats"));
        }
        let path = self.root.as_ref().map(|r| r.join(&name));
        match h.get(156).copied() {
            Some(b'5') => {
                if size != 0 {
                    return Err(bad("a directory has data"));
                }
                if let Some(path) = &path {
                    std::fs::DirBuilder::new()
                        .mode(0o700)
                        .create(path)
                        .map_err(|_| cannot(path))?;
                }
            }
            Some(b'0' | 0) => {
                self.file = path.as_deref().map(new_file).transpose()?;
                let rem = usize::try_from(size % 512).unwrap_or(0);
                let pad = if rem == 0 { 0 } else { BLOCK - rem };
                self.at = At::File { left: size, pad };
            }
            _ => return Err(bad("only regular files and directories are allowed")),
        }
        Ok(())
    }

    fn finish(&self) -> Result<(), CliError> {
        match self.at {
            At::End => Ok(()),
            _ => Err(bad("it ends early")),
        }
    }
}

/// An octal header field (NUL- or space-terminated).
fn octal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?;
    let digits = text.trim_matches(|c: char| c == '\0' || c == ' ');
    u64::from_str_radix(digits, 8).ok()
}

/// The entry's relative name (prefix/name), refused if absolute, with `..`, or empty.
fn entry_name(h: &[u8]) -> Result<String, CliError> {
    let field = |r: std::ops::Range<usize>| {
        let f = h.get(r).unwrap_or_default();
        let end = f.iter().position(|b| *b == 0).unwrap_or(f.len());
        std::str::from_utf8(f.get(..end).unwrap_or_default())
            .map_err(|_| bad("a name is not UTF-8"))
    };
    let (prefix, name) = (field(345..500)?, field(0..100)?);
    let full = if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    };
    let trimmed = full.trim_end_matches('/');
    let safe = !trimmed.is_empty()
        && Path::new(trimmed)
            .components()
            .all(|c| matches!(c, Component::Normal(_)));
    if !safe {
        return Err(bad("a name is absolute or leaves the directory"));
    }
    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unfinished_export_is_removed_when_dropped() {
        let base = std::env::temp_dir().join(format!("fort-export-{}", std::process::id()));
        let (file, dir) = (base.with_extension("tar"), base.with_extension("d"));
        for (sink, path) in [
            (
                Sink::File(new_file(&file).unwrap(), file.clone(), Unpack::check_only()),
                &file,
            ),
            (Sink::Dir(Unpack::new(&dir).unwrap()), &dir),
        ] {
            assert!(path.exists());
            drop(Unfinished { sink, done: false });
            assert!(!path.exists(), "{}", path.display());
        }
    }
}

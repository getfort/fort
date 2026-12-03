//! Secret values for `tool secret set` and `provider add|rotate` (PRV-004, design/10 §2.4): read
//! from a file, a variable or a pipe, never an argument, into buffers wiped on drop, and sent as
//! chunks that are views of those buffers (`Bytes`), never copies (SPA-393).
//!
//! Not wiped: the transport's own copies (tonic's encode buffer, h2 framing, rustls records;
//! design/08, PRV-004; SPA-446), and `serde_json`'s scratch buffer when a Vertex key file is
//! parsed.

use std::io::{IsTerminal as _, Read as _};
use std::path::Path;
use std::sync::Arc;

use prost::bytes::Bytes;
use zeroize::Zeroizing;

use crate::cmd::bundle::{failed, from_stdin};
use crate::{CliError, Ctx, exit};

/// The largest secret value (design/10 §2.3).
const MAX_SECRET: usize = 64 * 1024;

/// The largest chunk of one stream message.
const CHUNK: usize = 16 * 1024;

/// Where one secret value comes from.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Source<'a> {
    /// A regular file.
    File(&'a Path),
    /// A variable of the CLI's own environment.
    Env(&'a str),
    /// A pipe on stdin.
    Stdin,
    /// None given.
    Missing,
}

impl<'a> Source<'a> {
    /// The one source the flags give (clap allows only one).
    pub(crate) fn of(file: Option<&'a Path>, stdin: bool, env: Option<&'a str>) -> Self {
        match (file, env) {
            (Some(path), _) => Self::File(path),
            (None, Some(var)) => Self::Env(var),
            (None, None) if stdin => Self::Stdin,
            (None, None) => Self::Missing,
        }
    }
}

/// The secret value from `source`, at most 64 KiB, in a buffer wiped on drop. The buffer never
/// grows, so no copy is left behind; `stdin_flag` names the flag in the terminal error.
pub(crate) async fn read_value(
    ctx: &Ctx,
    source: Source<'_>,
    stdin_flag: &str,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let limit = u64::try_from(MAX_SECRET + 1).unwrap_or(u64::MAX);
    let value = match source {
        Source::File(path) => {
            let cannot = || failed(exit::ERROR, format!("cannot read `{}`", path.display()));
            let mut buf = Zeroizing::new(Vec::with_capacity(MAX_SECRET + 1));
            // A FIFO or a device may never end; stdin is for pipes.
            if !std::fs::metadata(path).map_err(|_| cannot())?.is_file() {
                let what = format!("`{}` is not a regular file", path.display());
                return Err(failed(exit::ERROR, what));
            }
            let f = std::fs::File::open(path).map_err(|_| cannot())?;
            f.take(limit).read_to_end(&mut buf).map_err(|_| cannot())?;
            buf
        }
        // The variable's own copy is moved into the wiped buffer, never copied.
        Source::Env(var) => std::env::var_os(var)
            .map(|v| Zeroizing::new(v.into_encoded_bytes()))
            .ok_or_else(|| unset(var))?,
        Source::Stdin => {
            if std::io::stdin().is_terminal() {
                return Err(CliError::Usage(format!(
                    "{stdin_flag} reads a pipe: pipe the value in, or read it from a file"
                )));
            }
            from_stdin(ctx, move |input| {
                let mut buf = Zeroizing::new(Vec::with_capacity(MAX_SECRET + 1));
                input.take(limit).read_to_end(&mut buf).map(|_| buf)
            })
            .await?
            .map_err(|_| failed(exit::ERROR, "cannot read stdin"))?
        }
        Source::Missing => Zeroizing::new(Vec::new()),
    };
    if value.len() > MAX_SECRET {
        return Err(failed(exit::INVALID, "the secret is larger than 64 KiB"));
    }
    if value.is_empty() {
        return Err(CliError::Usage("the secret is empty".to_owned()));
    }
    Ok(value)
}

/// A variable that is not set. Its name is repeated only when it is a valid name: a value
/// typed by mistake where the name belongs (`--api-key-env sk-…`) is never echoed.
fn unset(var: &str) -> CliError {
    let name = var.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if name {
        CliError::Usage(format!("environment variable `{var}` is not set"))
    } else {
        CliError::Usage(
            "the environment variable named is not set (give its name, not its value)".to_owned(),
        )
    }
}

/// Strips one trailing `\n` or `\r\n`, as an editor or `echo` leaves it, in place: the buffer
/// keeps its allocation and is wiped whole on drop.
pub(crate) fn trim_newline(value: &mut Zeroizing<Vec<u8>>) {
    let cut = match value.as_slice() {
        [.., b'\r', b'\n'] => 2,
        [.., b'\n'] => 1,
        _ => 0,
    };
    let keep = value.len() - cut;
    value.truncate(keep);
}

/// A wiped buffer shared by the chunks cut from it: wiped when the last one is dropped.
type Wiped = Arc<Zeroizing<Vec<u8>>>;

/// One chunk's bytes, read in place from its wiped buffer: `Bytes::from_owner` keeps the buffer
/// alive while the chunk lives, and nothing is copied.
struct WipedSlice {
    buf: Wiped,
    start: usize,
    end: usize,
}

impl AsRef<[u8]> for WipedSlice {
    fn as_ref(&self) -> &[u8] {
        self.buf.get(self.start..self.end).unwrap_or_default()
    }
}

/// A client stream: `first` (the header), then each field's value in chunks of at most 16 KiB,
/// each a view of its wiped buffer; `wrap` makes a message of a field's chunk. Cloned only to
/// retry after a refreshed sign-in; a clone shares the same buffers.
#[derive(Clone)]
pub(crate) struct Chunks<T> {
    first: Option<T>,
    fields: Arc<Vec<(i32, Wiped)>>,
    field: usize,
    at: usize,
    wrap: fn(i32, Bytes) -> T,
}

impl<T> Chunks<T> {
    /// The stream of `first`, then `fields` in order.
    pub(crate) fn new(
        first: T,
        fields: Vec<(i32, Zeroizing<Vec<u8>>)>,
        wrap: fn(i32, Bytes) -> T,
    ) -> Self {
        Self {
            first: Some(first),
            fields: Arc::new(fields.into_iter().map(|(f, v)| (f, Arc::new(v))).collect()),
            field: 0,
            at: 0,
            wrap,
        }
    }

    /// Each field's buffer, to see that it was dropped (and so wiped).
    #[cfg(test)]
    fn buffers(&self) -> Vec<std::sync::Weak<Zeroizing<Vec<u8>>>> {
        self.fields.iter().map(|(_, b)| Arc::downgrade(b)).collect()
    }
}

impl<T> Iterator for Chunks<T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        if let Some(first) = self.first.take() {
            return Some(first);
        }
        loop {
            let (field, value) = self.fields.get(self.field)?;
            let left = value.len().saturating_sub(self.at);
            if left == 0 {
                self.field += 1;
                self.at = 0;
                continue;
            }
            let (start, end) = (self.at, self.at + left.min(CHUNK));
            self.at = end;
            let slice = WipedSlice {
                buf: Arc::clone(value),
                start,
                end,
            };
            return Some((self.wrap)(*field, Bytes::from_owner(slice)));
        }
    }
}

#[cfg(test)]
#[path = "secret_tests.rs"]
mod tests;

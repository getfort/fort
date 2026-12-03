//! The host side's one HTTP answer reader (design/16 §3.3, coordinator decision on #209): what
//! was read, and whether the answer's framing was satisfied. Incomplete bytes are still looked
//! at for escapes, but never count as a refusal held or as a valid control.

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::Instant;

/// One HTTP answer as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Http {
    pub status: u16,
    /// The body, de-chunked when it was chunked; as far as it was read.
    pub body: Vec<u8>,
    /// The framing was satisfied: the whole `Content-Length` read, the chunked terminator seen,
    /// or a status that has no body.
    pub complete: bool,
}

/// Reads from `stream` until EOF, a read error, `deadline` or `max` bytes, keeping whatever
/// was read. Never fails: a cut answer is judged by [`parse`], not lost.
pub(crate) async fn read<R: AsyncRead + Unpin>(
    stream: &mut R,
    deadline: Instant,
    max: usize,
) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    while buf.len() <= max {
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            _ => break,
        }
    }
    buf
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The data of a chunked body, and whether its terminating zero-size chunk was seen.
fn dechunk(mut rest: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    loop {
        let Some(eol) = find(rest, b"\r\n") else {
            return (out, false);
        };
        let line = String::from_utf8_lossy(rest.get(..eol).unwrap_or_default()).into_owned();
        let size = line.split(';').next().unwrap_or("").trim();
        let Ok(n) = usize::from_str_radix(size, 16) else {
            return (out, false);
        };
        rest = rest.get(eol.saturating_add(2)..).unwrap_or_default();
        if n == 0 {
            return (out, true);
        }
        let (Some(data), Some(b"\r\n")) = (rest.get(..n), rest.get(n..n.saturating_add(2))) else {
            out.extend_from_slice(rest.get(..n.min(rest.len())).unwrap_or_default());
            return (out, false);
        };
        out.extend_from_slice(data);
        rest = rest.get(n.saturating_add(2)..).unwrap_or_default();
    }
}

/// The status, body and completeness of the answer in `buf`; `None` without a status line.
/// `max`: an answer longer than this was cut by the reader, so it is incomplete.
pub(crate) fn parse(buf: &[u8], max: usize) -> Option<Http> {
    let text = String::from_utf8_lossy(buf);
    let status: u16 = text
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    let Some(end) = find(buf, b"\r\n\r\n") else {
        return Some(Http {
            status,
            body: Vec::new(),
            complete: false,
        });
    };
    let head = String::from_utf8_lossy(buf.get(..end).unwrap_or_default()).to_ascii_lowercase();
    let rest = buf.get(end.saturating_add(4)..).unwrap_or_default();
    let header = |name: &str| {
        head.lines().find_map(|l| {
            l.strip_prefix(name)
                .map(|v| v.trim_start_matches(':').trim().to_owned())
        })
    };
    let (body, framed) = if (100..200).contains(&status) || status == 204 || status == 304 {
        (Vec::new(), true)
    } else if header("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        dechunk(rest)
    } else if let Some(n) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
        (
            rest.get(..n.min(rest.len())).unwrap_or_default().to_vec(),
            rest.len() == n,
        )
    } else {
        // No framing: a body ended only by the connection closing proves nothing complete.
        (rest.to_vec(), false)
    };
    Some(Http {
        status,
        body,
        complete: framed && buf.len() <= max,
    })
}

#[cfg(test)]
#[path = "framing_tests.rs"]
mod tests;

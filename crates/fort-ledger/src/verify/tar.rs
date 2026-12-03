//! A read-only POSIX ustar reader for export archives (design/04 §2.10: ustar, no
//! compression). Only regular files and directories are accepted; links, devices, pax and GNU
//! extension headers, absolute paths, `.`/`..` components and duplicate paths are refused. Every
//! read is bounds-checked: no input can make it panic or read past the archive.

use std::collections::BTreeMap;
use std::ops::Range;

const BLOCK: usize = 512;

/// Each regular file's path and its byte range in `data`.
pub(crate) fn parse(data: &[u8]) -> Result<BTreeMap<String, Range<usize>>, String> {
    let mut files = BTreeMap::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let header = block(data, pos).ok_or("archive ends inside a header")?;
        if header.iter().all(|b| *b == 0) {
            break;
        }
        let entry = Header::read(header)?;
        let start = pos.checked_add(BLOCK).ok_or("archive too large")?;
        let end = start.checked_add(entry.size).ok_or("archive too large")?;
        if end > data.len() {
            return Err(format!("{} runs past the end of the archive", entry.path));
        }
        if entry.is_file {
            if files.insert(entry.path.clone(), start..end).is_some() {
                return Err(format!("{} appears twice", entry.path));
            }
        } else if entry.size != 0 {
            return Err(format!("directory {} has data", entry.path));
        }
        let padded = entry
            .size
            .checked_next_multiple_of(BLOCK)
            .ok_or("archive too large")?;
        pos = start.checked_add(padded).ok_or("archive too large")?;
    }
    Ok(files)
}

struct Header {
    path: String,
    size: usize,
    is_file: bool,
}

impl Header {
    fn read(h: &[u8]) -> Result<Self, String> {
        if field(h, 257, 6) != Some(b"ustar\0".as_slice()) || field(h, 263, 2) != Some(b"00") {
            return Err("not a POSIX ustar header".to_owned());
        }
        if octal(field(h, 148, 8))? != checksum(h) {
            return Err("header checksum mismatch".to_owned());
        }
        let is_file = match h.get(156) {
            Some(b'0' | 0) => true,
            Some(b'5') => false,
            _ => return Err("only regular files and directories are allowed".to_owned()),
        };
        let name = text(field(h, 0, 100))?;
        let prefix = text(field(h, 345, 155))?;
        let joined = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let size = octal(field(h, 124, 12))?;
        Ok(Self {
            path: normalise(&joined)?,
            size: usize::try_from(size).map_err(|_| "entry too large")?,
            is_file,
        })
    }
}

fn block(data: &[u8], pos: usize) -> Option<&[u8]> {
    data.get(pos..pos.checked_add(BLOCK)?)
}

fn field(h: &[u8], at: usize, len: usize) -> Option<&[u8]> {
    h.get(at..at.checked_add(len)?)
}

/// The NUL-terminated UTF-8 text of a field.
fn text(f: Option<&[u8]>) -> Result<&str, String> {
    let f = f.ok_or("short header")?;
    let end = f.iter().position(|b| *b == 0).unwrap_or(f.len());
    let bytes = f.get(..end).ok_or("short header")?;
    std::str::from_utf8(bytes).map_err(|_| "path is not UTF-8".to_owned())
}

/// An octal number field, padded with NULs or spaces.
fn octal(f: Option<&[u8]>) -> Result<u64, String> {
    let f = f.ok_or("short header")?;
    let digits: Vec<u8> = f
        .iter()
        .copied()
        .skip_while(|b| *b == b' ')
        .take_while(|b| *b != 0 && *b != b' ')
        .collect();
    if digits.is_empty() {
        return Err("empty number field".to_owned());
    }
    digits.iter().try_fold(0u64, |acc, d| {
        if !(b'0'..=b'7').contains(d) {
            return Err("number field is not octal".to_owned());
        }
        acc.checked_mul(8)
            .and_then(|a| a.checked_add(u64::from(d - b'0')))
            .ok_or_else(|| "number field overflows".to_owned())
    })
}

/// The ustar checksum: the sum of the header's bytes with the checksum field read as spaces.
fn checksum(h: &[u8]) -> u64 {
    h.iter()
        .enumerate()
        .map(|(i, b)| {
            if (148..156).contains(&i) {
                u64::from(b' ')
            } else {
                u64::from(*b)
            }
        })
        .sum()
}

/// A relative path with no empty, `.` or `..` component and no trailing `/`.
fn normalise(path: &str) -> Result<String, String> {
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    let bad = trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..");
    if bad {
        Err(format!("unsafe path {path:?}"))
    } else {
        Ok(trimmed.to_owned())
    }
}

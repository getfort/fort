//! The deterministic POSIX ustar writer, and the reader for tars sent to `Apply`/`Validate`
//! (design/01 §2.3 step 4).
//!
//! The writer is ours rather than the `tar` crate's so the format never depends on a crate's
//! choices (its deterministic mode writes a non-zero mtime). The reader only extracts what a
//! canonical tar can contain; whether the tar *is* canonical is decided by re-emitting it and
//! comparing bytes (`source::hash`).

const BLOCK: usize = 512;
const NAME_LEN: usize = 100;
const PREFIX_LEN: usize = 155;
const CHKSUM_AT: usize = 148;

/// One regular file of a tar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TarEntry {
    pub path: Vec<u8>,
    pub data: Vec<u8>,
}

/// Splits a path into ustar `(prefix, name)`: the whole path as the name when it fits in 100
/// bytes, else split at the last `/` that leaves `prefix ≤ 155` and `name ≤ 100`. `None` when
/// no split fits (E0304).
pub(crate) fn split_path(path: &str) -> Option<(&str, &str)> {
    if path.len() <= NAME_LEN {
        return Some(("", path));
    }
    let (prefix, name) = path.rsplit_once('/')?;
    (prefix.len() <= PREFIX_LEN && !name.is_empty() && name.len() <= NAME_LEN)
        .then_some((prefix, name))
}

/// Writes the canonical tar of files already sorted by path. `None` when a path cannot be
/// stored (callers check [`split_path`] first).
pub(crate) fn write<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for (path, data) in files {
        out.extend_from_slice(&header(path, data.len())?);
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(BLOCK), 0);
    }
    out.resize(out.len() + 2 * BLOCK, 0);
    Some(out)
}

fn header(path: &str, size: usize) -> Option<Vec<u8>> {
    let (prefix, name) = split_path(path)?;
    let mut h = Vec::with_capacity(BLOCK);
    field(&mut h, name.as_bytes(), NAME_LEN);
    h.extend_from_slice(b"0000644\0"); // mode
    h.extend_from_slice(b"0000000\0"); // uid
    h.extend_from_slice(b"0000000\0"); // gid
    let size = format!("{size:011o}\0");
    (size.len() == 12).then_some(())?;
    h.extend_from_slice(size.as_bytes());
    h.extend_from_slice(b"00000000000\0"); // mtime
    h.extend_from_slice(b"        "); // chksum, as spaces while summing
    h.push(b'0'); // typeflag: regular file
    field(&mut h, b"", 100); // linkname
    h.extend_from_slice(b"ustar\0");
    h.extend_from_slice(b"00");
    field(&mut h, b"", 32 + 32 + 8 + 8); // uname, gname, devmajor, devminor
    field(&mut h, prefix.as_bytes(), PREFIX_LEN);
    h.resize(BLOCK, 0);
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    let chksum = format!("{sum:06o}\0 ");
    h.splice(CHKSUM_AT..CHKSUM_AT + 8, chksum.bytes());
    (h.len() == BLOCK).then_some(h)
}

fn field(h: &mut Vec<u8>, value: &[u8], len: usize) {
    h.extend_from_slice(value);
    h.resize(h.len() + len - value.len(), 0);
}

/// Reads the regular files of a tar. `None` for anything a canonical tar never contains or a
/// truncated archive: another entry type, a bad size field, data past the end, or no
/// end-of-archive block. At most `max_entries` entries are read (`None` beyond).
pub(crate) fn read(bytes: &[u8], max_entries: usize) -> Option<Vec<TarEntry>> {
    let mut entries = Vec::new();
    let mut at = 0;
    loop {
        let h = bytes.get(at..at + BLOCK)?;
        if h.iter().all(|&b| b == 0) {
            return Some(entries);
        }
        if entries.len() == max_entries || h.get(156) != Some(&b'0') {
            return None;
        }
        let size = octal(h.get(124..136)?)?;
        let start = at + BLOCK;
        let data = bytes.get(start..start.checked_add(size)?)?;
        let name = cstr(h.get(..NAME_LEN)?);
        let prefix = cstr(h.get(345..345 + PREFIX_LEN)?);
        let mut path = prefix.to_vec();
        if !prefix.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(name);
        entries.push(TarEntry {
            path,
            data: data.to_vec(),
        });
        at = start + size.next_multiple_of(BLOCK);
    }
}

fn cstr(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    field.get(..end).unwrap_or_default()
}

fn octal(field: &[u8]) -> Option<usize> {
    let digits = cstr(field);
    if digits.is_empty() || !digits.iter().all(|b| (b'0'..=b'7').contains(b)) {
        return None;
    }
    digits.iter().try_fold(0usize, |n, &d| {
        n.checked_mul(8)?.checked_add(usize::from(d - b'0'))
    })
}

#[cfg(test)]
#[path = "tar_tests.rs"]
mod tests;

//! Archive helpers shared by `backup`, `restore` and `upgrade` (design/11 §3.15): the deadline of
//! every `tar --zstd` call, and the parser for GNU `tar -tv` listings that the pre-scan reads
//! before anything is extracted (M15e plan step 2).

use std::time::Duration;

/// The throughput a deadline assumes: 20 MB/s.
const BYTES_PER_SEC: u64 = 20_000_000;
/// What every archive call gets on top: 5 minutes.
const BASE: Duration = Duration::from_mins(5);

/// The deadline of a `tar` call over `bytes` of input: `bytes ÷ 20 MB/s + 5 min`.
pub fn deadline(bytes: u64) -> Duration {
    BASE.saturating_add(Duration::from_secs(bytes / BYTES_PER_SEC))
}

/// The arguments that list `archive` in the form [`parse_listing`] reads.
pub fn list_args(archive: &str) -> Vec<String> {
    [
        "--zstd",
        "-tv",
        "--numeric-owner",
        "--quoting-style=escape",
        "-f",
        archive,
    ]
    .map(str::to_owned)
    .to_vec()
}

/// What one listed member is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberKind {
    /// `-`: a regular file.
    File,
    /// `d`: a directory.
    Dir,
    /// Anything else (symlink, hard link, device, FIFO, socket, contiguous file).
    Other(char),
}

/// One line of `tar -tv --numeric-owner --quoting-style=escape`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// The type character.
    pub kind: MemberKind,
    /// The size in bytes (0 for anything but a regular file).
    pub size: u64,
    /// The name as listed, without a trailing `/` (empty for a non-file, non-directory).
    pub name: String,
}

/// Why a listing line was not understood.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("archive listing line {line} cannot be read")]
pub struct ListingError {
    /// The 1-based line number (the line itself is never quoted: it is archive data).
    pub line: usize,
}

/// Splits off the first whitespace-separated word.
fn word(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    let end = s.find(char::is_whitespace)?;
    Some((s.get(..end)?, s.get(end..)?))
}

fn parse_line(line: &str) -> Option<Member> {
    let (perms, rest) = word(line)?;
    let kind = match perms.chars().next()? {
        '-' => MemberKind::File,
        'd' => MemberKind::Dir,
        other => MemberKind::Other(other),
    };
    let (_owner, rest) = word(rest)?;
    if let MemberKind::Other(_) = kind {
        // A device lists `major,minor` for its size; nothing more is needed to refuse it.
        return Some(Member {
            kind,
            size: 0,
            name: String::new(),
        });
    }
    let (size, rest) = word(rest)?;
    let (_date, rest) = word(rest)?;
    let (_time, rest) = word(rest)?;
    let name = rest.strip_prefix(' ')?;
    let name = name.strip_suffix('/').unwrap_or(name);
    if name.is_empty() {
        return None;
    }
    Some(Member {
        kind,
        size: size.parse().ok()?,
        name: name.to_owned(),
    })
}

/// Every member of a GNU `tar -tv` listing, in order.
pub fn parse_listing(text: &str) -> Result<Vec<Member>, ListingError> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| parse_line(l).ok_or(ListingError { line: i + 1 }))
        .collect()
}

/// A member name made relative and normal: the leading `./` is dropped (`.` itself gives `""`).
/// `None` means it is absolute, or has a `..`, an empty or `.` component, or an escape sequence.
pub fn normal_name(name: &str) -> Option<String> {
    if name == "." || name == "./" {
        return Some(String::new());
    }
    let rel = name.strip_prefix("./").unwrap_or(name);
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') {
        return None;
    }
    let ok = rel
        .split('/')
        .all(|c| !c.is_empty() && c != "." && c != "..");
    ok.then(|| rel.to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test")]
mod tests {
    use super::*;

    #[test]
    fn archive_deadline() {
        assert_eq!(deadline(0), Duration::from_mins(5));
        assert_eq!(
            deadline(40_000_000_000),
            Duration::from_mins(5) + Duration::from_secs(2000)
        );
        assert!(deadline(1 << 40) > deadline(1 << 30));
    }

    #[test]
    fn archive_listing_parses_gnu_lines() {
        let text = "drwx------ 0/0               0 2026-11-04 12:00 ./\n\
                    -rw------- 0/0            1234 2026-11-04 12:00 ./etc/fort/fortd.toml\n\
                    lrwxrwxrwx 0/0               0 2026-11-04 12:00 ./x -> /etc/passwd\n\
                    crw-r--r-- 0/0            1, 3 2026-11-04 12:00 ./null\n\
                    -rw------- 0/0               5 2026-11-04 12:00 ./a name\n";
        let m = parse_listing(text).unwrap();
        assert_eq!(m.len(), 5);
        assert_eq!((m[0].kind, m[0].name.as_str()), (MemberKind::Dir, "."));
        assert_eq!(
            (m[1].size, m[1].name.as_str()),
            (1234, "./etc/fort/fortd.toml")
        );
        assert_eq!(m[2].kind, MemberKind::Other('l'));
        assert_eq!(m[3].kind, MemberKind::Other('c'));
        assert_eq!(m[4].name, "./a name");
        assert!(parse_listing("garbage\n").is_err());
    }

    #[test]
    fn archive_names_must_be_normal() {
        assert_eq!(normal_name("./etc/fort").as_deref(), Some("etc/fort"));
        assert_eq!(normal_name(".").as_deref(), Some(""));
        for bad in ["/etc/x", "./../x", "a/../b", "a//b", "./a/./b", "a\\033b"] {
            assert_eq!(normal_name(bad), None, "{bad}");
        }
    }
}

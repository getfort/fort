//! Release tags: `v<x.y.z>` for a release, `v<x.y.z>-rc` or `v<x.y.z>-rc.<N>` for a dry run that
//! is never published. Anything else refuses. No semver crate is added.

/// A parsed release tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tag {
    /// `x.y.z`.
    pub version: (u64, u64, u64),
    /// `Some(0)` for `-rc`, `Some(N)` for `-rc.N` (N ≥ 1), `None` for a final release.
    pub rc: Option<u32>,
}

impl Tag {
    /// Whether this is a dry-run tag.
    pub fn is_rc(&self) -> bool {
        self.rc.is_some()
    }

    /// `x.y.z`.
    pub fn version_string(&self) -> String {
        let (x, y, z) = self.version;
        format!("{x}.{y}.{z}")
    }
}

fn number(part: &str) -> Option<u64> {
    let digits = !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let leading_zero = part.len() > 1 && part.starts_with('0');
    if digits && !leading_zero {
        part.parse().ok()
    } else {
        None
    }
}

/// Parses `v<x.y.z>[-rc[.N]]`.
pub fn parse_tag(tag: &str) -> Result<Tag, String> {
    let bad = || format!("tag `{tag}` is not v<x.y.z> or v<x.y.z>-rc[.N]");
    let rest = tag.strip_prefix('v').ok_or_else(bad)?;
    let (version, rc) = match rest.split_once('-') {
        None => (rest, None),
        Some((version, "rc")) => (version, Some(0)),
        Some((version, suffix)) => {
            let n = suffix
                .strip_prefix("rc.")
                .and_then(number)
                .ok_or_else(bad)?;
            let n = u32::try_from(n).ok().filter(|n| *n >= 1).ok_or_else(bad)?;
            (version, Some(n))
        }
    };
    let parts: Vec<u64> = version
        .split('.')
        .map(number)
        .collect::<Option<_>>()
        .ok_or_else(bad)?;
    match parts.as_slice() {
        [x, y, z] => Ok(Tag {
            version: (*x, *y, *z),
            rc,
        }),
        _ => Err(bad()),
    }
}

/// The tag's version must equal the manifest's `fort_version`.
pub fn check_version(tag: &Tag, fort_version: &str) -> Result<(), String> {
    if tag.version_string() == fort_version {
        Ok(())
    } else {
        Err(format!(
            "tag version {} differs from the manifest's fort_version {fort_version}",
            tag.version_string()
        ))
    }
}

/// The highest final tag below `current`'s version (API-003: `buf breaking` runs against the
/// previous release). rc tags and tags that don't parse never count; `None` before the first
/// release.
pub fn previous(all: &[String], current: &str) -> Option<String> {
    let current = parse_tag(current).ok()?;
    all.iter()
        .filter_map(|t| parse_tag(t).ok().map(|p| (p, t)))
        .filter(|(p, _)| !p.is_rc() && p.version < current.version)
        .max_by_key(|(p, _)| p.version)
        .map(|(_, t)| t.clone())
}

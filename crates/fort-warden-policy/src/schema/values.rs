//! The common value types of design/01 §2.4 (`name`, `duration`, `image_ref`, `host_pattern`,
//! `cidr`, `binary_path`, `env_map`, …) and the `kind`/`name` header every document has.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use fort_core::InvalidValue;
use fort_core::policy_ir::{BinaryPattern, EnvName, HostPattern, ImageRef, IpNet, LabelKey};

use super::common::{Ctx, Fields, all, is_deceptive};
use super::predicate::exact_decimal;
use crate::diag::DiagCode;
use crate::yaml::{Spanned, Value};

/// An `env_map`: names and values with their spans, in source order.
pub(crate) type EnvMap = Vec<(Spanned<EnvName>, Spanned<String>)>;

/// Checks `kind` against the directory's kind (E0207).
pub(crate) fn kind(cx: &mut Ctx<'_>, f: &Fields<'_>) {
    let Some(v) = f.req(cx, "kind") else { return };
    let Some(s) = cx.string(v, "kind") else {
        return;
    };
    let want = cx.kind.as_str();
    if s != want {
        let message = format!("`kind` must be `{want}` for a file in this directory");
        cx.error(v.span, DiagCode::E0207, message);
    }
}

/// The required `name`: valid for `make` (E0204) and equal to `expected`, the file stem or the
/// project directory (E0206).
pub(crate) fn name<T: AsRef<str>>(
    cx: &mut Ctx<'_>,
    f: &Fields<'_>,
    expected: &str,
    make: impl FnOnce(String) -> Result<T, InvalidValue>,
) -> Option<Spanned<T>> {
    let v = f.req(cx, "name")?;
    let name = cx.newtype(v, "name", make)?;
    if name.value.as_ref() != expected {
        let message = format!("`name` must be `{expected}`, the name of its file or directory");
        cx.error(v.span, DiagCode::E0206, message);
        return None;
    }
    Some(name)
}

/// `description`: at most `max` characters, default `""`.
pub(crate) fn description(cx: &mut Ctx<'_>, f: &Fields<'_>, max: usize) -> Option<String> {
    match f.get("description") {
        Some(v) => cx.text(v, "description", max),
        None => Some(String::new()),
    }
}

/// `labels`: keys `^[a-z0-9][a-z0-9._/-]{0,62}$`, values at most 256 characters.
pub(crate) fn labels(cx: &mut Ctx<'_>, f: &Fields<'_>) -> Option<BTreeMap<LabelKey, String>> {
    let Some(v) = f.get("labels") else {
        return Some(BTreeMap::new());
    };
    let entries = cx.map(v, "labels")?;
    let pairs = entries.iter().map(|(k, v)| {
        let key = Spanned {
            value: Value::String(k.value.clone()),
            span: k.span,
        };
        let key = cx.newtype(&key, "labels", LabelKey::new);
        let value = cx.text(v, "labels", 256);
        Some((key?.value, value?))
    });
    pairs.collect::<Vec<_>>().into_iter().collect()
}

/// An `env_map`: at most 128 keys `^[A-Za-z_][A-Za-z0-9_]{0,127}$`, values at most 4 KiB with
/// no NUL, at most 64 KiB in total.
pub(crate) fn env_map(cx: &mut Ctx<'_>, f: &Fields<'_>) -> Option<EnvMap> {
    let Some(v) = f.get("env") else {
        return Some(Vec::new());
    };
    let entries = cx.map(v, "env")?;
    if entries.len() > 128 {
        cx.error(v.span, DiagCode::E0205, "`env` has more than 128 variables");
        return None;
    }
    let total: usize = entries
        .iter()
        .map(|(k, v)| {
            k.value.len()
                + if let Value::String(s) = &v.value {
                    s.len()
                } else {
                    0
                }
        })
        .sum();
    if total > 64 << 10 {
        cx.error(v.span, DiagCode::E0205, "`env` is larger than 64 KiB");
        return None;
    }
    let pairs = entries.iter().map(|(k, v)| {
        let key = Spanned {
            value: Value::String(k.value.clone()),
            span: k.span,
        };
        let key = cx.newtype(&key, "env", EnvName::new);
        let value = argv_string(cx, v, "env", 4096);
        Some((
            key?,
            Spanned {
                value: value?,
                span: v.span,
            },
        ))
    });
    pairs.collect::<Vec<_>>().into_iter().collect()
}

/// A string of at most `max_bytes` bytes with no NUL: an argv item or env value.
fn argv_string(
    cx: &mut Ctx<'_>,
    v: &Spanned<Value>,
    key: &str,
    max_bytes: usize,
) -> Option<String> {
    let s = cx.string(v, key)?;
    if s.len() > max_bytes {
        let message = format!("each `{key}` value is at most {max_bytes} bytes");
        cx.error(v.span, DiagCode::E0205, message);
        return None;
    }
    if s.contains('\0') {
        cx.error(
            v.span,
            DiagCode::E0204,
            format!("`{key}` values must not contain NUL"),
        );
        return None;
    }
    Some(s.to_owned())
}

/// A list of `min..=256` argv strings of at most 4096 bytes (`command`, `args`).
pub(crate) fn argv(
    cx: &mut Ctx<'_>,
    v: &Spanned<Value>,
    key: &str,
    min: usize,
) -> Option<Vec<String>> {
    let items = cx.seq(v, key, min, 256);
    all(items, |item| argv_string(cx, item, key, 4096))
}

/// `ports`: 1–16 unique integers in 1..=65535.
pub(crate) fn ports(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<BTreeSet<u16>> {
    let items = cx.seq(v, "ports", 1, 16);
    let ports = all(items, |p| {
        let n = cx.int_in(p, "ports", 1, 65_535)?;
        Some((u16::try_from(n).ok()?, p.span))
    })?;
    let mut set = BTreeSet::new();
    for (port, span) in ports {
        if !set.insert(port) {
            cx.error(span, DiagCode::E0208, format!("duplicate port {port}"));
            return None;
        }
    }
    Some(set)
}

/// A `duration`, `^[1-9][0-9]{0,5}(s|m|h)$`, within `lo..=hi`.
pub(crate) fn duration(
    cx: &mut Ctx<'_>,
    v: &Spanned<Value>,
    key: &str,
    (lo, hi): (Duration, Duration),
    range_code: DiagCode,
) -> Option<Duration> {
    let s = cx.string(v, key)?;
    let parsed = s
        .split_at_checked(s.len().saturating_sub(1))
        .and_then(|(n, unit)| {
            let unit = match unit {
                "s" => 1,
                "m" => 60,
                "h" => 3600,
                _ => return None,
            };
            let digits = (1..=6).contains(&n.len())
                && !n.starts_with('0')
                && n.bytes().all(|c| c.is_ascii_digit());
            let n: u64 = n.parse().ok().filter(|_| digits)?;
            Some(Duration::from_secs(n * unit))
        });
    let Some(d) = parsed else {
        let message = format!("`{key}` must be a whole number of s, m or h, e.g. `15m`");
        cx.error(v.span, DiagCode::E0204, message);
        return None;
    };
    if d < lo || d > hi {
        let message = format!("`{key}` must be between {} and {}", human(lo), human(hi));
        cx.error(v.span, range_code, message);
        return None;
    }
    Some(d)
}

/// `cpus`: a number with at most 3 decimals within `lo..=hi` thousandths, in thousandths.
pub(crate) fn cpus(cx: &mut Ctx<'_>, v: &Spanned<Value>, (lo, hi): (u32, u32)) -> Option<u32> {
    // Exact, from the number's source text (see `exact_decimal`): thousandths must be whole.
    let milli = match v.value {
        Value::Int(n) => Some(n.saturating_mul(1000)),
        Value::Float(x) => {
            exact_decimal(cx, v, x).and_then(|d| (d.0 % 10 == 0).then_some(d.0 / 10))
        }
        _ => {
            cx.wrong_type(v, "cpus", "a number");
            return None;
        }
    };
    let Some(milli) = milli else {
        // Too many decimals, unless the number is out of range anyway.
        let huge = matches!(v.value, Value::Float(x) if x.abs() > f64::from(hi) / 1000.0);
        if !huge {
            cx.error(v.span, DiagCode::E0204, "`cpus` has at most 3 decimals");
            return None;
        }
        return range_error(cx, v, (lo, hi));
    };
    match u32::try_from(milli) {
        Ok(m) if (lo..=hi).contains(&m) => Some(m),
        _ => range_error(cx, v, (lo, hi)),
    }
}

/// E0205 for `cpus` outside `lo..=hi` thousandths.
fn range_error(cx: &mut Ctx<'_>, v: &Spanned<Value>, (lo, hi): (u32, u32)) -> Option<u32> {
    let message = format!(
        "`cpus` must be between {} and {}",
        f64::from(lo) / 1000.0,
        f64::from(hi) / 1000.0
    );
    cx.error(v.span, DiagCode::E0205, message);
    None
}

/// An `image_ref` pinned by digest (POL-003, TLH-004).
pub(crate) fn image(cx: &mut Ctx<'_>, f: &Fields<'_>) -> Option<Spanned<ImageRef>> {
    let v = f.req(cx, "image")?;
    cx.newtype(v, "image", |s| s.parse())
}

/// A list of `binary_path`s; W0204 for each glob when `warn_globs` (the agent's own list, so an
/// egress subset does not warn twice).
pub(crate) fn binaries(
    cx: &mut Ctx<'_>,
    v: &Spanned<Value>,
    min: usize,
    warn_globs: bool,
) -> Option<Vec<Spanned<BinaryPattern>>> {
    let items = cx.seq(v, "binaries", min, 32);
    all(items, |b| {
        if let Value::String(text) = &b.value
            && text.chars().any(is_deceptive)
        {
            let message = "`binaries` paths must not contain control or invisible characters";
            cx.error(b.span, DiagCode::E0204, message);
            return None;
        }
        let path = cx.newtype(b, "binaries", BinaryPattern::new)?;
        if warn_globs && path.value.as_str().contains(['*', '?', '[']) {
            cx.warn(
                b.span,
                DiagCode::W0204,
                "binary pattern is a glob: it may match more executables than intended",
            );
        }
        Some(path)
    })
}

/// A `host_pattern`: one trailing dot is stripped; OpenShell wildcards need at least three
/// labels, `*` only inside the first label or as a whole later label, and `**` only as the
/// whole first label.
pub(crate) fn host(
    cx: &mut Ctx<'_>,
    v: &Spanned<Value>,
    key: &str,
) -> Option<Spanned<HostPattern>> {
    cx.newtype(v, key, |s| {
        // One trailing dot is stripped from a DNS name; an IP literal is only its canonical text.
        let s = match s.strip_suffix('.') {
            Some(name) if name.parse::<std::net::IpAddr>().is_err() => name,
            _ => &s,
        };
        let bad = InvalidValue::new(
            "HostPattern",
            "a wildcard needs 3 or more labels, `*` only in the first label or as a whole middle label, `**` only as the whole first label, and a literal last label",
        );
        if s.contains('*') {
            let labels: Vec<&str> = s.split('.').collect();
            let first_ok = labels.first().is_some_and(|l| *l == "**" || !l.contains("**"));
            let rest_ok = labels.iter().skip(1).all(|l| *l == "*" || !l.contains('*'));
            // Fort is narrower than OpenShell here: `*` in the top-level label (`github.*`)
            // would reach any registrant of the name under every TLD.
            let last_ok = labels.last().is_some_and(|l| !l.contains('*'));
            if labels.len() < 3 || !first_ok || !rest_ok || !last_ok {
                return Err(bad);
            }
        }
        HostPattern::new(s)
    })
}

/// A `cidr` in canonical form.
pub(crate) fn cidr(cx: &mut Ctx<'_>, v: &Spanned<Value>, key: &str) -> Option<Spanned<IpNet>> {
    cx.newtype(v, key, |s| s.parse())
}

/// A whole number of hours, minutes or seconds, as a `duration` is written.
fn human(d: Duration) -> String {
    match d.as_secs() {
        s if s % 3600 == 0 => format!("{}h", s / 3600),
        s if s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

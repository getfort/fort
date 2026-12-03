//! Diff and widening classification: egress (design/01 §3.6, O9). An entry is compared by name;
//! a kept entry that changed is D122 unless every part of the new entry is provably inside the
//! old one, which is D123.

use std::collections::BTreeMap;
use std::net::IpAddr;

use fort_core::policy_ir::{
    AccessPreset, EgressIntent, EgressKind, EgressName, HostPattern, HttpMethodOrAny, IpNet,
    RestAccess,
};

use super::model::{ChangeClass, DiffChange, class, pairs};

/// D120–D123 for one agent's egress entries.
pub(super) fn diff(
    a: &[EgressIntent],
    b: &[EgressIntent],
    at: &dyn Fn(u16, ChangeClass, String) -> DiffChange,
    out: &mut Vec<DiffChange>,
) {
    for (name, x, y) in pairs(&by_name(a), &by_name(b)) {
        let change = match (x, y) {
            (None, Some(e)) => {
                at(120, class(true), format!("egress {name} added")).values::<(), _>(None, Some(*e))
            }
            (Some(e), None) => at(121, class(false), format!("egress {name} removed"))
                .values::<_, ()>(Some(*e), None),
            (Some(x), Some(y)) if x != y => {
                let (code, widens) = if widens(x, y) {
                    (122, true)
                } else {
                    (123, false)
                };
                at(code, class(widens), format!("egress {name} modified"))
                    .values(Some(*x), Some(*y))
            }
            _ => continue,
        };
        out.push(change);
    }
}

fn by_name(v: &[EgressIntent]) -> BTreeMap<&EgressName, &EgressIntent> {
    v.iter().map(|e| (&e.name, e)).collect()
}

/// True unless every part of `new` is provably inside `old`.
pub(super) fn widens(old: &EgressIntent, new: &EgressIntent) -> bool {
    let EgressIntent {
        name: _,
        host,
        ports,
        allowed_ips,
        kind,
        binaries,
    } = new;
    !host_within(host, &old.host)
        || !ports.is_subset(&old.ports)
        || allowed_ips
            .iter()
            .any(|n| !old.allowed_ips.iter().any(|o| net_within(n, o)))
        // A non-empty list replaces OpenShell's internal-address check with an allowlist; an
        // empty one falls back to that check, which lets every public address through.
        || (allowed_ips.is_empty() && !old.allowed_ips.is_empty())
        || binaries.iter().any(|x| !old.binaries.contains(x))
        || kind_widens(&old.kind, kind)
}

/// `new` matches only names `old` matches: equal, or `old` is `*.d` and `new` is one literal
/// label followed by `.d`. Anything else (`**`, a deeper name, a new wildcard) is unproven.
pub(super) fn host_within(new: &HostPattern, old: &HostPattern) -> bool {
    let (new, old) = (new.as_str(), old.as_str());
    if new == old {
        return true;
    }
    let Some(domain) = old.strip_prefix("*.") else {
        return false;
    };
    !new.contains('*')
        && new
            .strip_suffix(domain)
            .and_then(|l| l.strip_suffix('.'))
            .is_some_and(|label| !label.is_empty() && !label.contains('.'))
}

/// `new` lies inside `old`: same family, a prefix at least as long, the same leading bits.
pub(super) fn net_within(new: &IpNet, old: &IpNet) -> bool {
    let bits = |a: IpAddr| match a {
        IpAddr::V4(v) => (u128::from(v.to_bits()), 32_u32),
        IpAddr::V6(v) => (v.to_bits(), 128_u32),
    };
    let ((n, n_len), (o, o_len)) = (bits(new.addr()), bits(old.addr()));
    let shift = n_len.saturating_sub(u32::from(old.prefix()));
    n_len == o_len
        && new.prefix() >= old.prefix()
        && n.checked_shr(shift).unwrap_or(0) == o.checked_shr(shift).unwrap_or(0)
}

fn kind_widens(old: &EgressKind, new: &EgressKind) -> bool {
    match (old, new) {
        (EgressKind::Tcp, _) => false,
        (EgressKind::Rest(_), EgressKind::Tcp) => true,
        (EgressKind::Rest(o), EgressKind::Rest(n)) => rest_widens(o, n),
    }
}

/// Preset rank up, or any switch between preset and rules, or a rule not covered by an old one.
fn rest_widens(old: &RestAccess, new: &RestAccess) -> bool {
    match (old, new) {
        (RestAccess::Preset(o), RestAccess::Preset(n)) => rank(*n) > rank(*o),
        (RestAccess::Rules(o), RestAccess::Rules(n)) => n.iter().any(|r| {
            !o.iter().any(|p| {
                p.path == r.path && (p.method == r.method || p.method == HttpMethodOrAny::Any)
            })
        }),
        _ => true,
    }
}

const fn rank(p: AccessPreset) -> u8 {
    match p {
        AccessPreset::ReadOnly => 0,
        AccessPreset::ReadWrite => 1,
        AccessPreset::Full => 2,
    }
}

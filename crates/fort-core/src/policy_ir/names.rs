//! Name and value newtypes used by the IR (design/01 §2.4, §2.7).
//!
//! Each one validates its charset and length on construction and on deserialisation; the
//! compiler adds the rules that need context (reserved names, uniqueness, existence) and reports
//! them as diagnostics.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::InvalidValue;
use crate::ids::{ascii_name, digest_newtype, lower_digit, lower_digit_dash, validated_string};

/// design/01 `name`: `^[a-z0-9][a-z0-9-]{0,62}$`.
fn is_name(s: &str) -> bool {
    ascii_name(s, 63, lower_digit, lower_digit_dash)
}

validated_string!(
    /// A project name: `^[a-z]([a-z0-9-]{0,17}[a-z0-9])?$` (an OpenShell workspace name, a
    /// DNS-1123 label, so it does not end with a hyphen: R12, M0 L-B4, SPA-321).
    ProjectName,
    "must match ^[a-z]([a-z0-9-]{0,17}[a-z0-9])?$",
    |s| ascii_name(s, 19, |c| c.is_ascii_lowercase(), lower_digit_dash) && !s.ends_with('-')
);

impl ProjectName {
    /// The reserved project of `doctor --probe` (R60, R74).
    pub const PROBE: &'static str = "fort-probe";

    /// True for the reserved probe project.
    pub fn is_probe(&self) -> bool {
        self.0 == Self::PROBE
    }
}

validated_string!(
    /// An agent name within its project: `^[a-z0-9][a-z0-9-]{0,62}$`.
    AgentName,
    "must match ^[a-z0-9][a-z0-9-]{0,62}$",
    is_name
);
validated_string!(
    /// A tool-server name: `^[a-z0-9][a-z0-9-]{0,62}$`; it appears in `/tools/<name>/mcp` (R46).
    /// `fort-core::toolhost::ToolServerName` is this type.
    ServerName,
    "must match ^[a-z0-9][a-z0-9-]{0,62}$",
    is_name
);
validated_string!(
    /// A ruleset name: `^[a-z0-9][a-z0-9-]{0,62}$`.
    RulesetName,
    "must match ^[a-z0-9][a-z0-9-]{0,62}$",
    is_name
);
validated_string!(
    /// An egress entry name, unique within its agent: `^[a-z0-9][a-z0-9-]{0,62}$`.
    EgressName,
    "must match ^[a-z0-9][a-z0-9-]{0,62}$",
    is_name
);
validated_string!(
    /// A tool secret name: `^[a-z0-9][a-z0-9-]{0,62}$` (design/10 §2.2; re-exported by
    /// `fort-core::toolhost`).
    SecretName,
    "must match ^[a-z0-9][a-z0-9-]{0,62}$",
    is_name
);
validated_string!(
    /// A model provider name, unique per project: `^[a-z][a-z0-9-]{0,30}$` (design/08 §2.1;
    /// re-exported by `fort-core::provider`).
    ProviderName,
    "must match ^[a-z][a-z0-9-]{0,30}$",
    |s| ascii_name(s, 31, |c| c.is_ascii_lowercase(), lower_digit_dash)
);
validated_string!(
    /// An MCP tool name: `^[A-Za-z0-9_.-]{1,128}$` (OpenShell `strict_tool_names`).
    ToolName,
    "must match ^[A-Za-z0-9_.-]{1,128}$",
    |s| ascii_name(s, 128, is_tool_char, is_tool_char)
);
validated_string!(
    /// A tool pattern as written: the `ToolName` charset plus `*` and `?`, 1–128 bytes.
    ToolPattern,
    "must match ^[A-Za-z0-9_.*?-]{1,128}$",
    |s| ascii_name(s, 128, is_pattern_char, is_pattern_char)
);
validated_string!(
    /// A deny or ask reason: `^[a-z][a-z0-9_]{0,54}$`, so `arc_deny_<slug>` fits ENF-010. Engines
    /// also use it for the fixed reasons (`no_matching_rule`, `unknown_tool`, …, design/01 §2.9),
    /// so the reserved names are not rejected here: a rule's `reason` must not be one
    /// ([`ReasonSlug::is_reserved`], the compiler's E0505).
    ReasonSlug,
    "must match ^[a-z][a-z0-9_]{0,54}$",
    |s| ascii_name(s, 55, |c| c.is_ascii_lowercase(), |c| lower_digit(c) || c == b'_')
);

impl ReasonSlug {
    /// True for a fixed gate suffix or a reserved prefix, which a rule's `reason` may not use
    /// (E0505, R33).
    pub fn is_reserved(&self) -> bool {
        RESERVED_REASON_SUFFIXES.contains(&self.0.as_str())
            || RESERVED_REASON_PREFIXES
                .iter()
                .any(|p| self.0.starts_with(p))
    }
}

/// Suffixes of fixed gate codes a rule's `reason` may not take (design/01 §2.4, E0505).
pub const RESERVED_REASON_SUFFIXES: &[&str] = &[
    "no_matching_rule",
    "unknown_tool",
    "tool_server_not_allowed",
    "arguments_not_object",
    "method_not_allowed",
    "transport_not_allowed",
    "approval_cap",
    "approval_rate",
    "sandbox_unknown",
    "sandbox_mismatch",
    "entry_config",
    "target_unknown",
    "server_unknown",
    "header_abuse",
    "http_method",
    "stopped",
];

/// Prefixes reserved for gate codes (design/01 §2.4, E0505).
pub const RESERVED_REASON_PREFIXES: &[&str] = &["mcp_", "a2a_", "limit_", "declined_"];
validated_string!(
    /// A label key: `^[a-z0-9][a-z0-9._/-]{0,62}$` (metadata only).
    LabelKey,
    "must match ^[a-z0-9][a-z0-9._/-]{0,62}$",
    |s| ascii_name(s, 63, lower_digit, |c| lower_digit_dash(c) || c == b'.' || c == b'/')
);
validated_string!(
    /// An environment variable name: `^[A-Za-z_][A-Za-z0-9_]{0,127}$`.
    EnvName,
    "must match ^[A-Za-z_][A-Za-z0-9_]{0,127}$",
    |s| ascii_name(
        s,
        128,
        |c| c.is_ascii_alphabetic() || c == b'_',
        |c| c.is_ascii_alphanumeric() || c == b'_'
    )
);
validated_string!(
    /// An MCP method name (e.g. `tools/list`): 1–128 printable ASCII bytes without spaces. Which
    /// methods are allowed is the compiler's rule (ENF-006, design/01 §2.4.3).
    McpMethod,
    "must be 1-128 printable ASCII characters without spaces",
    |s| (1..=128).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic())
);
validated_string!(
    /// A full rule id: `<project>/agents/<agent>#<id>` or `<project>/rulesets/<ruleset>#<id>`.
    RuleId,
    "must be <project>/(agents|rulesets)/<name>#<rule id>",
    is_rule_id
);
validated_string!(
    /// The compiler that produced an IR, e.g. `fort-warden-policy@0.1.0`: 1–64 printable ASCII
    /// bytes without spaces.
    CompilerVersion,
    "must be 1-64 printable ASCII characters without spaces",
    |s| (1..=64).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic())
);
validated_string!(
    /// A `glob` predicate operand as written: at most 512 bytes, no NUL.
    GlobPattern,
    "must be at most 512 bytes without NUL",
    |s| s.len() <= 512 && !s.contains('\0')
);
validated_string!(
    /// A `regex` predicate operand as written (anchoring is applied when compiled): at most 512
    /// bytes, no NUL.
    RegexSource,
    "must be at most 512 bytes without NUL",
    |s| s.len() <= 512 && !s.contains('\0')
);
validated_string!(
    /// A path inside the policy repo: relative, `/`-separated, no empty, `.` or `..` segment.
    RepoPath,
    "must be a relative path of 1-4096 bytes without empty, . or .. segments",
    |s| (1..=4096).contains(&s.len())
        && !s.contains(['\0', '\\'])
        && s.split('/').all(|seg| !matches!(seg, "" | "." | ".."))
);
validated_string!(
    /// A lowercase DNS name, an OpenShell wildcard host or an IP literal; at most 253 bytes, no
    /// trailing dot. A name whose last label starts with a digit (`127.1`, `a.0x1`), a wildcard
    /// with no label starting with a letter (`10.*.*.*`) and an IPv6 spelling of an IPv4 address
    /// (`::ffff:127.0.0.1`) are refused: an address is only its canonical literal. Wildcard placement rules are the compiler's.
    HostPattern,
    "must be a lowercase host name, wildcard host or IP literal of at most 253 bytes",
    is_host_pattern
);
validated_string!(
    /// An executable allowed network access: absolute, at most 4096 bytes, no empty, `.` or `..`
    /// segment (so no `//` or trailing `/`), no `\`, `{` or `}`; OpenShell glob syntax (`*`, `?`,
    /// `[…]`) allowed after a literal first segment.
    BinaryPattern,
    "must be an absolute path with a literal first segment, no empty, . or .. segment and no \\ { }",
    is_binary_pattern
);
validated_string!(
    /// An OpenShell REST path glob: starts with `/`, at most 1024 bytes, printable ASCII.
    PathGlob,
    "must start with / and be at most 1024 printable ASCII bytes",
    |s| s.starts_with('/') && s.len() <= 1024 && s.bytes().all(|c| c.is_ascii_graphic())
);

digest_newtype!(
    /// `sha256(JCS(ir))` with every `source`, `bundle_hash` and `ir_hash` removed: the semantic
    /// identity of a bundle (design/01 §2.7).
    IrHash
);
digest_newtype!(
    /// A SHA-256 digest, e.g. an image digest.
    Sha256Digest
);

fn is_tool_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"_.-".contains(&c)
}

fn is_pattern_char(c: u8) -> bool {
    is_tool_char(c) || c == b'*' || c == b'?'
}

fn is_rule_id(s: &str) -> bool {
    let Some((path, id)) = s.split_once('#') else {
        return false;
    };
    let mut parts = path.split('/');
    let (Some(project), Some(kind), Some(file), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    ProjectName::new(project).is_ok()
        && matches!(kind, "agents" | "rulesets")
        && is_name(file)
        && is_name(id)
}

fn is_host_pattern(s: &str) -> bool {
    if let Ok(ip) = s.parse::<IpAddr>() {
        // Canonical text only (lowercase, compressed IPv6), and an IPv4 address only dotted.
        return ip.to_string() == s && !is_ipv4_in_ipv6(ip);
    }
    // A last label that is a number to `inet_aton` or the WHATWG host parser (decimal, octal or
    // `0x` hex: `127.1`, `0x7f000001`, `a.0x1`) makes the name an IPv4 address. Every such
    // label starts with a digit and no top-level domain does, so a name whose last label
    // starts with a digit must be a canonical literal above or nothing.
    let last_numeric = s
        .rsplit('.')
        .next()
        .is_some_and(|l| l.starts_with(|c: char| c.is_ascii_digit()));
    // Without a label that starts with a letter, a wildcard pattern (`10.*.*.*`) can only
    // spell addresses.
    let has_name_label = s
        .split('.')
        .any(|l| l.starts_with(|c: char| c.is_ascii_lowercase()));
    s.len() <= 253
        && !last_numeric
        && has_name_label
        && s.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|c| lower_digit_dash(c) || c == b'*')
        })
}

/// IPv6 ranges whose addresses carry an IPv4 address, as `(network bits, prefix length)`:
/// IPv4-compatible `::/96`, IPv4-mapped `::ffff:0:0/96`, IPv4-translated `::ffff:0:0:0/96`
/// (RFC 2765), NAT64 `64:ff9b::/96` and its local-use `64:ff9b:1::/48` (RFC 8215), and 6to4
/// `2002::/16`. Teredo (`2001::/32`) is left out: its IPv4 address is XOR-obfuscated, so a Teredo
/// address is not an IPv4 address spelled in IPv6 the way these are.
const IPV4_IN_IPV6: [(u128, u32); 6] = [
    (0, 96),
    (0xffff << 32, 96),
    (0xffff << 48, 96),
    (0x0064_ff9b << 96, 96),
    (0x0064_ff9b_0001 << 80, 48),
    (0x2002 << 112, 16),
];

/// True if every address of the IPv6 net `bits/prefix` lies in one of [`IPV4_IN_IPV6`], so the
/// net only spells IPv4 addresses (an address is a `/128`). `::` and `::1` (the net `::/127`)
/// are IPv6's own and stay allowed.
fn embeds_ipv4(bits: u128, prefix: u32) -> bool {
    let inside = |net: u128, len: u32| {
        prefix >= len
            && bits.checked_shr(128 - len).unwrap_or(0) == net.checked_shr(128 - len).unwrap_or(0)
    };
    !inside(0, 127) && IPV4_IN_IPV6.iter().any(|&(net, len)| inside(net, len))
}

/// An IPv6 address that spells an IPv4 one ([`embeds_ipv4`]).
fn is_ipv4_in_ipv6(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if embeds_ipv4(v6.to_bits(), 128))
}

/// The IPv4 address an IPv6 address spells ([`embeds_ipv4`]): 6to4 (`2002::/16`) in bits
/// 16–47, the NAT64 local-use `/48` in the RFC 6052 layout (bits 48–63 and 72–87), and the low
/// 32 bits for the `/96` forms (compatible, mapped, translated, NAT64). `None` for any other
/// address, `::` and `::1` included.
pub(crate) fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let bits = v6.to_bits();
    if !embeds_ipv4(bits, 128) {
        return None;
    }
    let low = |shift: u32, width: u32| (bits >> shift) & ((1_u128 << width) - 1);
    let v4 = if bits >> 112 == 0x2002 {
        low(80, 32)
    } else if bits >> 80 == 0x0064_ff9b_0001 {
        (low(64, 16) << 16) | low(40, 16)
    } else {
        low(0, 32)
    };
    u32::try_from(v4).ok().map(Ipv4Addr::from_bits)
}

/// No empty (`//`, trailing `/`), `.` or `..` segment, and no `\` escape or `{…}` alternation,
/// so a literal path has one spelling. A character class (`[c]url`) can still match the same
/// file as a literal: compare patterns by what they match, never as text.
fn is_binary_pattern(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('/') else {
        return false;
    };
    let first = rest.split('/').next().unwrap_or_default();
    s.len() <= 4096
        && !s.contains(['\0', '\\', '{', '}'])
        && !first.contains(['*', '?', '['])
        && rest.split('/').all(|seg| !matches!(seg, "" | "." | ".."))
}

/// An IP network in canonical form (host bits zero), text `<addr>/<prefix>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// Validates that `prefix` fits the address family and that the host bits are zero, and
    /// refuses an IPv6 net that lies wholly in an IPv4-embedding range (`::ffff:127.0.0.0/104`,
    /// `64:ff9b::7f00:0/120`): an IPv4 net is written as one. Wider nets (`::/0`) are allowed.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, InvalidValue> {
        let (bits, max) = match addr {
            IpAddr::V4(a) => (u128::from(a.to_bits()) << 96, 32),
            IpAddr::V6(a) => (a.to_bits(), 128),
        };
        if prefix > max {
            return Err(InvalidValue::new("IpNet", "prefix longer than the address"));
        }
        let host_bits = u128::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
        if bits & host_bits != 0 {
            return Err(InvalidValue::new("IpNet", "host bits must be zero"));
        }
        if addr.is_ipv6() && embeds_ipv4(bits, u32::from(prefix)) {
            return Err(InvalidValue::new(
                "IpNet",
                "an IPv6 net that only spells IPv4 addresses must be written as an IPv4 net",
            ));
        }
        Ok(Self { addr, prefix })
    }

    /// True if the net holds an address that reaches an IPv4 destination: any IPv4 net, or an
    /// IPv6 net overlapping an IPv4-embedding range (`::/0`, `2000::/3`, `::fffe:0:0/95`).
    /// Overlap checks (E0601, E0606, E0607) must compare such a net with IPv4 entries too;
    /// looking only at [`Self::addr`] misses them. `::/127` (`::` and `::1`) is IPv6's own.
    pub fn overlaps_ipv4(&self) -> bool {
        let IpAddr::V6(a) = self.addr else {
            return true;
        };
        let (bits, prefix) = (a.to_bits(), u32::from(self.prefix));
        let own = prefix >= 127 && bits >> 1 == 0;
        !own && IPV4_IN_IPV6.iter().any(|&(net, len)| {
            let common = prefix.min(len);
            common == 0 || bits.checked_shr(128 - common) == net.checked_shr(128 - common)
        })
    }

    /// The network address.
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The prefix length.
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for IpNet {
    type Err = InvalidValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = InvalidValue::new("IpNet", "must be <ip>/<prefix> in canonical form");
        let (addr, prefix) = s.split_once('/').ok_or(bad)?;
        let net = Self::new(
            addr.parse().map_err(|_| bad)?,
            prefix.parse().map_err(|_| bad)?,
        )?;
        // One text per network: no `+8`, `08` or uppercase IPv6.
        if net.to_string() == s {
            Ok(net)
        } else {
            Err(bad)
        }
    }
}

impl TryFrom<String> for IpNet {
    type Error = InvalidValue;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<IpNet> for String {
    fn from(n: IpNet) -> String {
        n.to_string()
    }
}

/// An MCP protocol revision a tool server speaks (design/01 §2.4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum McpVersion {
    /// `2025-03-26` (the only revision with JSON-RPC batches).
    #[serde(rename = "2025-03-26")]
    V2025_03_26,
    /// `2025-06-18`.
    #[serde(rename = "2025-06-18")]
    V2025_06_18,
    /// `2025-11-25`.
    #[serde(rename = "2025-11-25")]
    V2025_11_25,
    /// `2026-07-28`.
    #[serde(rename = "2026-07-28")]
    V2026_07_28,
}

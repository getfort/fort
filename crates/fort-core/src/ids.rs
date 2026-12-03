//! Typed id newtypes (`AgentId`, `ApprovalId`, …), `Generation`, `BundleHash` and the other
//! identities every crate passes around (architecture §C, design/15 S4).
//!
//! ULID ids parse from either case and print uppercase (design/15 S4); reason codes carry the
//! lowercase form (`arc_ask_<ulid>`, ENF-010), which parses back (design/09 I-6).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::error::InvalidValue;
use crate::policy_ir::{AgentKey, AgentName, ProjectName};

/// Declares a ULID id newtype with case-insensitive parsing and uppercase display.
macro_rules! ulid_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(Ulid);

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }

        impl $name {
            /// Wraps a ULID.
            pub const fn from_ulid(u: Ulid) -> Self {
                Self(u)
            }

            /// The ULID.
            pub const fn ulid(self) -> Ulid {
                self.0
            }

            /// Parses only the canonical uppercase text, as the entry-config wire form and the
            /// store require (design/02 §2.3, design/15 S4); `FromStr` also accepts lowercase.
            pub fn parse_upper(s: &str) -> Result<Self, InvalidValue> {
                s.parse::<Self>().ok().filter(|id| id.to_string() == s).ok_or(InvalidValue::new(
                    stringify!($name),
                    "must be a 26-character uppercase ULID",
                ))
            }

            /// The lowercase text form used inside reason codes (`arc_ask_<id>`, ENF-010).
            pub fn to_lowercase(self) -> String {
                self.0.to_string().to_ascii_lowercase()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl FromStr for $name {
            type Err = InvalidValue;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                // Only the canonical text (either case) is accepted: the decoder would also take
                // Crockford aliases and wrap a first character above 7, giving one id two texts.
                Ulid::from_string(s)
                    .ok()
                    .filter(|u| u.to_string().eq_ignore_ascii_case(s))
                    .map(Self)
                    .ok_or(InvalidValue::new(stringify!($name), "must be a 26-character ULID"))
            }
        }
    };
}
pub(crate) use ulid_id;

/// Declares a 32-byte digest newtype whose text form is 64 lowercase hex characters.
macro_rules! digest_newtype {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 32]);

        impl $name {
            /// Wraps raw digest bytes.
            pub const fn from_bytes(b: [u8; 32]) -> Self {
                Self(b)
            }

            /// The raw digest bytes.
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&$crate::ids::hex_lower(&self.0))
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self)
            }
        }

        impl std::str::FromStr for $name {
            type Err = $crate::error::InvalidValue;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                $crate::ids::parse_hex32(s).map(Self).ok_or($crate::error::InvalidValue::new(
                    stringify!($name),
                    "must be 64 lowercase hex characters",
                ))
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}
pub(crate) use digest_newtype;

/// Declares a validated `String` newtype: `new` checks `$valid`, serde goes through `new`.
macro_rules! validated_string {
    ($(#[$doc:meta])* $name:ident, $why:literal, $valid:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Validates and wraps `s`.
            pub fn new(s: impl Into<String>) -> Result<Self, $crate::error::InvalidValue> {
                let s = s.into();
                let valid: fn(&str) -> bool = $valid;
                if valid(&s) {
                    Ok(Self(s))
                } else {
                    Err($crate::error::InvalidValue::new(stringify!($name), $why))
                }
            }

            /// The validated text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl std::str::FromStr for $name {
            type Err = $crate::error::InvalidValue;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = $crate::error::InvalidValue;

            fn try_from(s: String) -> Result<Self, Self::Error> {
                Self::new(s)
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl std::borrow::Borrow<str> for $name {
            fn borrow(&self) -> &str {
                &self.0
            }
        }
    };
}
pub(crate) use validated_string;

/// Lowercase hex of `bytes`.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            out.push(char::from(
                DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0'),
            ));
        }
    }
    out
}

/// Parses exactly 64 lowercase hex characters.
pub(crate) fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
        let [hi, lo] = pair else { return None };
        *slot = (nibble(*hi)? << 4) | nibble(*lo)?;
    }
    Some(out)
}

/// True if `s` is `first` followed by 0..`max_len - 1` characters of `rest` (ASCII only).
pub(crate) fn ascii_name(
    s: &str,
    max_len: usize,
    first: fn(u8) -> bool,
    rest: fn(u8) -> bool,
) -> bool {
    match s.as_bytes().split_first() {
        Some((f, tail)) => s.len() <= max_len && first(*f) && tail.iter().all(|c| rest(*c)),
        None => false,
    }
}

/// `[a-z0-9-]`
pub(crate) fn lower_digit_dash(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'
}

/// `[a-z0-9]`
pub(crate) fn lower_digit(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

ulid_id!(
    /// A deployed agent (design/15 `agents.id`).
    AgentId
);
ulid_id!(
    /// A project (design/15 `projects.id`).
    ProjectId
);
ulid_id!(
    /// A pending or decided approval (design/03 §2.1).
    ApprovalId
);
ulid_id!(
    /// A grant created by an approved decision (design/03 §2.1).
    GrantId
);
ulid_id!(
    /// A human or service-account principal (design/05 §2.1).
    PrincipalId
);
ulid_id!(
    /// One gate decision: one per `EvaluateHttpRequest`; in the ledger, the attestation and logs (design/02 §2.3).
    DecisionId
);
ulid_id!(
    /// A step-up challenge (design/03 §2.1).
    ChallengeId
);
ulid_id!(
    /// One engaged stop (design/03 §2.1).
    StopId
);

validated_string!(
    /// OpenShell's sandbox id (the only non-ULID entity id besides runtime ops, design/15 S4).
    SandboxId,
    "must be 1-128 printable ASCII characters without spaces",
    |s| (1..=128).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic())
);

validated_string!(
    /// The tenant of every tenant-scoped row (design/15 S1); always `"default"` in v0.
    OrgId,
    "must match ^[a-z][a-z0-9-]{0,62}$",
    |s| ascii_name(s, 63, |c| c.is_ascii_lowercase(), lower_digit_dash)
);

impl OrgId {
    /// The only org in v0.
    pub const DEFAULT_NAME: &'static str = "default";
}

impl Default for OrgId {
    fn default() -> Self {
        Self(Self::DEFAULT_NAME.to_owned())
    }
}

validated_string!(
    /// A policy engine and its version, e.g. `"cedar@4.14.0"` (POL-010, LED-006), or `"none"`:
    /// what a decision taken with no bundle loaded records, with `BundleHash::NONE` (R58).
    EngineId,
    "must be none or <engine>@<version>, engine ^[a-z][a-z0-9-]{0,31}$, version ^[0-9A-Za-z.+-]{1,31}$",
    |s| s == EngineId::NONE_TEXT || s.split_once('@').is_some_and(|(engine, version)| {
        ascii_name(engine, 32, |c| c.is_ascii_lowercase(), lower_digit_dash)
            && (1..=31).contains(&version.len())
            && version.bytes().all(|c| c.is_ascii_alphanumeric() || b".+-".contains(&c))
    })
);

impl EngineId {
    /// The text of [`EngineId::none`].
    pub const NONE_TEXT: &'static str = "none";

    /// No engine: a decision taken before any bundle was loaded (design/04 §2.2, R58).
    pub fn none() -> Self {
        Self(Self::NONE_TEXT.to_owned())
    }

    /// True for [`EngineId::none`].
    pub fn is_none(&self) -> bool {
        self.0 == Self::NONE_TEXT
    }
}

/// One sandbox incarnation of an agent (R10). In-place restarts and in-place policy updates keep
/// it; recreating the sandbox bumps it. Valid range `1 ..= 2^53 - 1` (it crosses a protobuf
/// `Struct` number in the middleware entry config, design/02 §2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct Generation(u64);

impl Generation {
    /// The first generation of an agent.
    pub const FIRST: Self = Self(1);
    /// The largest generation (`2^53 - 1`, exact in an f64).
    pub const MAX: Self = Self((1 << 53) - 1);

    /// Validates `1 <= g <= 2^53 - 1`.
    pub fn new(g: u64) -> Result<Self, InvalidValue> {
        if (Self::FIRST.0..=Self::MAX.0).contains(&g) {
            Ok(Self(g))
        } else {
            Err(InvalidValue::new("Generation", "must be in 1..=2^53-1"))
        }
    }

    /// The number.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The following generation, or `None` past `MAX`.
    pub fn next(self) -> Option<Self> {
        Self::new(self.0.checked_add(1)?).ok()
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl TryFrom<u64> for Generation {
    type Error = InvalidValue;

    fn try_from(g: u64) -> Result<Self, Self::Error> {
        Self::new(g)
    }
}

impl From<Generation> for u64 {
    fn from(g: Generation) -> u64 {
        g.0
    }
}

digest_newtype!(
    /// SHA-256 of the canonical bundle tar (POL-001). Text form: 64 lowercase hex, no prefix
    /// (the middleware entry wire form, R34); people see `sha256:<hex>` (`prefixed`).
    BundleHash
);

impl BundleHash {
    /// Recorded, with [`EngineId::none`], by a gate deny taken before a bundle was chosen (R58;
    /// the codes are design/04 §2.2's list).
    pub const NONE: Self = Self([0; 32]);

    /// `sha256:<64 lowercase hex>`, the human-facing form (design/01 §2.3).
    pub fn prefixed(&self) -> String {
        format!("sha256:{self}")
    }
}

/// The daemon identity of one agent (design/06 §2.7, R80): what `GateRegistry::stage_deployment`
/// takes and what `AgentIds` maps IR names to. Declared here so `fort-core::gate` compiles before
/// `fort-core::runtime` (M01d) exists; `runtime` re-exports it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRef {
    /// The agent's id.
    pub id: AgentId,
    /// Its project's id.
    pub project_id: ProjectId,
    /// Its project's name (`fort-probe` selects the gate's probe slot, R74).
    pub project_name: ProjectName,
    /// The agent's name within the project.
    pub name: AgentName,
}

impl AgentRef {
    /// The IR key of this agent (`<project>/<agent>`).
    pub fn key(&self) -> AgentKey {
        AgentKey {
            project: self.project_name.clone(),
            agent: self.name.clone(),
        }
    }
}

validated_string!(
    /// A configured OIDC issuer's handle, e.g. `"corp"`: `^[a-z][a-z0-9-]{0,31}$` (design/05 §2.1;
    /// re-exported by `fort-core::identity`).
    IssuerName,
    "must match ^[a-z][a-z0-9-]{0,31}$",
    |s| ascii_name(s, 32, |c| c.is_ascii_lowercase(), lower_digit_dash)
);
validated_string!(
    /// An OIDC issuer's exact `iss` value: 1–2048 printable ASCII bytes without spaces.
    IssuerUrl,
    "must be 1-2048 printable ASCII characters without spaces",
    |s| (1..=2048).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic())
);
validated_string!(
    /// A Slack workspace id: `^[TE][A-Z0-9]{2,20}$`.
    SlackTeamId,
    "must match ^[TE][A-Z0-9]{2,20}$",
    |s| s.len() >= 3 && ascii_name(s, 21, |c| c == b'T' || c == b'E', upper_digit)
);
validated_string!(
    /// A Slack user id: `^[UW][A-Z0-9]{2,20}$`.
    SlackUserId,
    "must match ^[UW][A-Z0-9]{2,20}$",
    |s| s.len() >= 3 && ascii_name(s, 21, |c| c == b'U' || c == b'W', upper_digit)
);

fn upper_digit(c: u8) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_digit()
}

/// An IdP group, qualified by its issuer (RBAC-010; design/05 §2.1, re-exported by
/// `fort-core::identity`). Build it with [`GroupKey::new`]; deserialisation validates too.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "GroupKeyFields", into = "GroupKeyFields")]
pub struct GroupKey {
    /// The issuer that asserted the group.
    pub issuer: IssuerUrl,
    /// The group name, 1–256 bytes.
    pub name: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupKeyFields {
    issuer: IssuerUrl,
    name: String,
}

impl TryFrom<GroupKeyFields> for GroupKey {
    type Error = InvalidValue;

    fn try_from(f: GroupKeyFields) -> Result<Self, Self::Error> {
        Self::new(f.issuer, f.name)
    }
}

impl From<GroupKey> for GroupKeyFields {
    fn from(g: GroupKey) -> Self {
        Self {
            issuer: g.issuer,
            name: g.name,
        }
    }
}

impl GroupKey {
    /// Validates the name length.
    pub fn new(issuer: IssuerUrl, name: impl Into<String>) -> Result<Self, InvalidValue> {
        let name = name.into();
        if (1..=256).contains(&name.len()) {
            Ok(Self { issuer, name })
        } else {
            Err(InvalidValue::new("GroupKey", "name must be 1-256 bytes"))
        }
    }
}

#[cfg(test)]
#[path = "ids_tests.rs"]
mod tests;

//! Record, command and row types that only the store and the crates above it name
//! (design/15 §2.5.2, R78). Every other type in a repository signature comes from `fort-core`.
//!
//! Field lists follow the design/15 §2.2/§2.3 columns. A value the store reads back is
//! validated through the `fort-core` type; a value that does not validate is
//! [`StoreError::Corrupt`](crate::error::StoreError::Corrupt).

use std::fmt;

pub use fort_core::{ActorRef, OrgId, TimestampMs};

mod agent;
mod apply_step_up;
mod approval;
mod bundle;
mod identity;
mod ledger;
mod local_accounts;
mod meta;
mod providers;
mod requests;
mod runtime_stop;
mod stepup;
mod tools;

pub use agent::*;
pub use apply_step_up::*;
pub use approval::*;
pub use bundle::*;
pub use identity::*;
pub use ledger::*;
pub use local_accounts::*;
pub use meta::*;
pub use providers::*;
pub use requests::*;
pub use runtime_stop::*;
pub use stepup::*;
pub use tools::*;

/// Declares a fieldless enum stored as TEXT, with `as_str`, `Display` and a fallible `parse`.
/// The sets are open in SQL (design/15 S6): an unknown stored value is `Corrupt`.
macro_rules! text_enum {
    ($(#[$doc:meta])* $name:ident { $($(#[$vdoc:meta])* $variant:ident => $text:literal,)+ }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$vdoc])* $variant,)+
        }

        impl $name {
            /// Every value.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The stored text.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }

            /// The value of a stored text; `None` for a text this binary does not know.
            pub fn parse(s: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.as_str() == s)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}
pub(crate) use text_enum;

/// Default page size.
pub const DEFAULT_PAGE_LIMIT: u32 = 100;
/// Largest page size; a larger `limit` is clamped.
pub const MAX_PAGE_LIMIT: u32 = 500;

/// One page request: keyset paging, never `OFFSET` (design/15 §2.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// `1..=500`; the store clamps a value outside the range into it.
    pub limit: u32,
    /// Where the previous page ended; `None` for the first page.
    pub after: Option<PageToken>,
}

impl Page {
    /// The first page of `limit` items.
    pub const fn first(limit: u32) -> Self {
        Self { limit, after: None }
    }

    /// `limit` clamped into `1..=MAX_PAGE_LIMIT`.
    pub const fn effective_limit(&self) -> u32 {
        if self.limit == 0 {
            1
        } else if self.limit > MAX_PAGE_LIMIT {
            MAX_PAGE_LIMIT
        } else {
            self.limit
        }
    }
}

impl Default for Page {
    fn default() -> Self {
        Self::first(DEFAULT_PAGE_LIMIT)
    }
}

/// One page of results.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageOf<T> {
    /// The items, in the repository's stable order.
    pub items: Vec<T>,
    /// The token for the next page; `None` on the last page.
    pub next: Option<PageToken>,
}

/// An opaque, keyset-encoded position. Only the store that issued a token decodes it; a token it
/// cannot decode is `StoreError::Constraint("page_token")`. It carries the position only: org,
/// project and stream filters always come from the request, so a token never widens a query.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PageToken(String);

impl PageToken {
    /// Wraps the text a client sent back.
    pub fn from_wire(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// The text to send to the client.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Tokens encode keys, not secrets, but they come from clients; `Debug` shows only the length.
impl fmt::Debug for PageToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PageToken({} bytes)", self.0.len())
    }
}

text_enum!(
    /// `desired` of projects, agents and tool servers (the one closed set, design/15 S6).
    Desired {
        /// Keep it running.
        Present => "present",
        /// Remove it.
        Absent => "absent",
    }
);

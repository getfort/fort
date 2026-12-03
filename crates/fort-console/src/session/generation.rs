//! Public-to-browser equality metadata, independently drawn for one authenticated entry.
use zeroize::Zeroizing;

/// Not a credential, principal identifier, or derivative of either.
pub(crate) struct UiGeneration([u8; 32]);

impl UiGeneration {
    pub(crate) fn generate() -> Option<Self> {
        Self::from_source(crate::rand::bytes32)
    }

    fn from_source(draw: impl FnOnce() -> Option<Zeroizing<[u8; 32]>>) -> Option<Self> {
        draw().map(|bytes| Self(*bytes))
    }

    pub(crate) fn text(&self) -> String {
        use std::fmt::Write as _;
        self.0
            .iter()
            .fold(String::with_capacity(64), |mut out, byte| {
                let _ = write!(out, "{byte:02x}");
                out
            })
    }

    #[cfg(test)]
    pub(crate) const fn for_test(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

#[cfg(test)]
#[path = "generation_tests.rs"]
mod tests;

//! `serde(with)` for a secret held in `Zeroizing<String>`: written as a JSON string, read into a
//! `String` that is moved, never copied, into `Zeroizing` (SPA-344).

use serde::{Deserialize, Deserializer, Serializer};
use zeroize::Zeroizing;

pub(crate) fn serialize<S: Serializer>(v: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v.as_str())
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

/// The same for an optional secret: `null` when absent.
pub(crate) mod option {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    #[expect(
        clippy::ref_option,
        reason = "serde(with) passes the field by reference"
    )]
    pub(crate) fn serialize<S: Serializer>(
        v: &Option<Zeroizing<String>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match v {
            Some(t) => s.serialize_some(t.as_str()),
            None => s.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Zeroizing<String>>, D::Error> {
        Option::<String>::deserialize(d).map(|t| t.map(Zeroizing::new))
    }
}

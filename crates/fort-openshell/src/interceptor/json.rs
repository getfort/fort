//! The gateway's `ProtoJSON` `Struct`s as JSON, and field access that reads the lowerCamelCase
//! name first and the `snake_case` name as a fallback (design/07 §3.4 notes). Every failure is a
//! fixed [`Bad`] text, never request content, so it can travel as `Malformed.detail`.

use std::collections::BTreeMap;

use prost_types::value::Kind;
use serde_json::{Map, Number, Value};

/// Why a body could not be read (fixed text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Bad(pub(crate) &'static str);

/// `s` as a JSON object. A NaN or infinite number, and a value with no kind, are refused.
pub(crate) fn to_json(s: &prost_types::Struct) -> Result<Map<String, Value>, Bad> {
    s.fields
        .iter()
        .map(|(k, v)| Ok((k.clone(), value(v)?)))
        .collect()
}

fn value(v: &prost_types::Value) -> Result<Value, Bad> {
    Ok(match v.kind.as_ref().ok_or(Bad("value_kind"))? {
        Kind::NullValue(_) => Value::Null,
        Kind::BoolValue(b) => Value::Bool(*b),
        Kind::NumberValue(n) => Value::Number(Number::from_f64(*n).ok_or(Bad("number"))?),
        Kind::StringValue(s) => Value::String(s.clone()),
        Kind::ListValue(l) => Value::Array(l.values.iter().map(value).collect::<Result<_, _>>()?),
        Kind::StructValue(s) => Value::Object(to_json(s)?),
    })
}

/// The `snake_case` spelling of a lowerCamelCase field name.
fn snake(camel: &str) -> String {
    camel.chars().fold(String::new(), |mut s, c| {
        if c.is_ascii_uppercase() {
            s.push('_');
        }
        s.push(c.to_ascii_lowercase());
        s
    })
}

/// One JSON object of a gateway message.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Obj<'a>(pub(crate) &'a Map<String, Value>);

impl<'a> Obj<'a> {
    /// The field `camel` (or its `snake_case` name); `null` and absent are `None`. Both names
    /// present is ambiguous and refused.
    fn get(self, camel: &str) -> Result<Option<&'a Value>, Bad> {
        let snake = snake(camel);
        let first = self.0.get(camel);
        let second = if snake == camel {
            None
        } else {
            self.0.get(&snake)
        };
        match (first, second) {
            (Some(_), Some(_)) => Err(Bad("duplicate_field")),
            (Some(Value::Null) | None, None) | (None, Some(Value::Null)) => Ok(None),
            (Some(v), None) | (None, Some(v)) => Ok(Some(v)),
        }
    }

    /// Whether the field is set (not absent, not `null`).
    pub(crate) fn has(self, camel: &str) -> Result<bool, Bad> {
        Ok(self.get(camel)?.is_some())
    }

    /// A string; `""` when absent.
    pub(crate) fn str(self, camel: &str) -> Result<&'a str, Bad> {
        match self.get(camel)? {
            None => Ok(""),
            Some(Value::String(s)) => Ok(s),
            Some(_) => Err(Bad("field_type")),
        }
    }

    /// A boolean; `false` when absent.
    pub(crate) fn bool(self, camel: &str) -> Result<bool, Bad> {
        match self.get(camel)? {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(Bad("field_type")),
        }
    }

    /// A `uint32`: an integral number or a decimal string; `0` when absent.
    pub(crate) fn u32(self, camel: &str) -> Result<u32, Bad> {
        u32::try_from(self.u64(camel)?).map_err(|_| Bad("number"))
    }

    /// A `uint64`: a decimal string (`ProtoJSON`'s form) or an integral number; `0` when absent.
    pub(crate) fn u64(self, camel: &str) -> Result<u64, Bad> {
        match self.get(camel)? {
            None => Ok(0),
            Some(Value::String(s)) => s.parse().map_err(|_| Bad("number")),
            Some(Value::Number(n)) => integral(n),
            Some(_) => Err(Bad("field_type")),
        }
    }

    /// A nested object; `None` when absent.
    pub(crate) fn obj(self, camel: &str) -> Result<Option<Obj<'a>>, Bad> {
        match self.get(camel)? {
            None => Ok(None),
            Some(Value::Object(m)) => Ok(Some(Obj(m))),
            Some(_) => Err(Bad("field_type")),
        }
    }

    /// A list; empty when absent.
    pub(crate) fn list(self, camel: &str) -> Result<&'a [Value], Bad> {
        match self.get(camel)? {
            None => Ok(&[]),
            Some(Value::Array(a)) => Ok(a),
            Some(_) => Err(Bad("field_type")),
        }
    }

    /// A `map<string, string>`; empty when absent.
    pub(crate) fn str_map(self, camel: &str) -> Result<BTreeMap<String, String>, Bad> {
        let Some(m) = self.obj(camel)? else {
            return Ok(BTreeMap::new());
        };
        m.0.iter()
            .map(|(k, v)| match v {
                Value::String(s) => Ok((k.clone(), s.clone())),
                _ => Err(Bad("field_type")),
            })
            .collect()
    }
}

/// A JSON number that is a non-negative integer.
fn integral(n: &Number) -> Result<u64, Bad> {
    if let Some(u) = n.as_u64() {
        return Ok(u);
    }
    let f = n.as_f64().ok_or(Bad("number"))?;
    // 2^53: every integer up to it is exact in an f64.
    if f.fract() == 0.0 && (0.0..=9_007_199_254_740_992.0).contains(&f) {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "checked integral and within 0..=2^53 above"
        )]
        let u = f as u64;
        return Ok(u);
    }
    Err(Bad("number"))
}

#[cfg(test)]
#[path = "json_tests.rs"]
mod tests;

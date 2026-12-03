//! `fort.yaml`, the bundle root (design/01 §2.4.1).

use super::common::Ctx;
use super::reserved::Place;
use super::values::{description, kind};
use crate::diag::DiagCode;
use crate::yaml::{Spanned, Value};

/// `fort.yaml`.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct BundleDoc {
    /// Always 1 in this version.
    pub(crate) schema_version: u32,
    /// At most 1024 characters.
    pub(crate) description: String,
}

/// Shapes `fort.yaml`.
pub(crate) fn bundle(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<BundleDoc> {
    let f = cx.fields(
        v,
        "",
        Place::Mapping,
        &["kind", "schema_version", "description"],
    )?;
    kind(cx, &f);
    let version = f.req(cx, "schema_version").and_then(|v| match v.value {
        Value::Int(1) => Some(1),
        Value::Int(_) => {
            cx.error(v.span, DiagCode::E0305, "`schema_version` must be 1");
            None
        }
        _ => {
            cx.wrong_type(v, "schema_version", "an integer");
            None
        }
    });
    let description = description(cx, &f, 1024);
    Some(BundleDoc {
        schema_version: version?,
        description: description?,
    })
}

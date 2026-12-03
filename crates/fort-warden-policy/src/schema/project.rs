//! `projects/<p>/project.yaml` (design/01 §2.4.2). The name follows R12: it becomes the
//! OpenShell workspace name, a DNS-1123 label of at most 19 characters.

use std::collections::BTreeMap;

use fort_core::policy_ir::{LabelKey, ProjectName};

use super::common::Ctx;
use super::reserved::Place;
use super::values::{description, kind, labels, name};
use crate::yaml::{Spanned, Value};

/// A project.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ProjectDoc {
    /// `^[a-z]([a-z0-9-]{0,17}[a-z0-9])?$` (no trailing hyphen), equal to the directory name.
    pub(crate) name: Spanned<ProjectName>,
    /// At most 1024 characters.
    pub(crate) description: String,
    /// Metadata only.
    pub(crate) labels: BTreeMap<LabelKey, String>,
}

/// Shapes a project document in directory `dir`.
pub(crate) fn project(cx: &mut Ctx<'_>, v: &Spanned<Value>, dir: &str) -> Option<ProjectDoc> {
    let known = ["kind", "name", "description", "labels"];
    let f = cx.fields(v, "", Place::Mapping, &known)?;
    kind(cx, &f);
    let name = name(cx, &f, dir, ProjectName::new);
    let description = description(cx, &f, 1024);
    let labels = labels(cx, &f);
    Some(ProjectDoc {
        name: name?,
        description: description?,
        labels: labels?,
    })
}

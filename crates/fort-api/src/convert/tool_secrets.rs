//! Tool secret metadata as `fort.v1.ToolSecretMeta` (design/10 §2.4). Metadata only: no value,
//! no sealed bytes, no KEK id ever reaches a client (API-002, TLH-005).

use fort_core::ActorRef;
use fort_core::toolhost::{SecretKind, SecretMeta};
use fort_proto::v1 as pb;

use super::common::ts;

/// The proto kind of `k`.
pub fn kind(k: SecretKind) -> pb::ToolSecretKind {
    match k {
        SecretKind::Opaque => pb::ToolSecretKind::Opaque,
        SecretKind::Registry => pb::ToolSecretKind::Registry,
    }
}

/// A request's kind; `UNSPECIFIED` and unknown values are `None`.
pub fn kind_from(raw: i32) -> Option<SecretKind> {
    match pb::ToolSecretKind::try_from(raw).ok()? {
        pb::ToolSecretKind::Opaque => Some(SecretKind::Opaque),
        pb::ToolSecretKind::Registry => Some(SecretKind::Registry),
        pb::ToolSecretKind::Unspecified => None,
    }
}

/// Who set it: a principal by its id (the store keeps no kind), the admin socket and fortd by
/// their actor text.
pub fn actor_ref(a: &ActorRef) -> pb::PrincipalRef {
    let (id, kind) = match a.principal_id() {
        Some(p) => (p.to_string(), pb::PrincipalKind::Unspecified),
        None if a.is_system() => (a.as_str().to_owned(), pb::PrincipalKind::System),
        None if a.as_str().starts_with("break-glass:") => {
            (a.as_str().to_owned(), pb::PrincipalKind::LocalAdmin)
        }
        None => (a.as_str().to_owned(), pb::PrincipalKind::Unspecified),
    };
    pb::PrincipalRef {
        id,
        kind: kind.into(),
        display: String::new(),
    }
}

/// `m` as the API shows it.
pub fn meta(m: &SecretMeta) -> pb::ToolSecretMeta {
    pb::ToolSecretMeta {
        project_id: m.project.to_string(),
        name: m.name.as_str().to_owned(),
        kind: kind(m.kind).into(),
        version: m.version,
        created_by: Some(actor_ref(&m.created_by)),
        updated_time: Some(ts(m.updated_at)),
    }
}

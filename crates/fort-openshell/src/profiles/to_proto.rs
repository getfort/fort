//! A rendered profile's YAML as `openshell.v1.ProviderProfile` (M10c C3). The templates use
//! OpenShell's YAML spellings, not proto JSON (`category: inference`, `refresh_before_seconds`
//! where the proto has a `Duration`), so every key is mapped by hand. A key this converter does
//! not know is an error, so a template change is never silently dropped (fail closed). Errors
//! are fixed text: no profile content.

use fort_core::provider::RenderedProfile;

use super::lint::{Node, load};
use crate::pb::openshell::sandbox::v1 as sb;
use crate::pb::openshell::v1;

/// A rendered profile that does not convert.
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("provider profile does not convert: {what}")]
pub struct ConvertError {
    /// What is wrong, as fixed text.
    pub what: &'static str,
}

const fn fail(what: &'static str) -> ConvertError {
    ConvertError { what }
}

type R<T> = Result<T, ConvertError>;

/// `p` as the gateway's message; its YAML `id` must be `p.id`.
pub(crate) fn convert(p: &RenderedProfile) -> R<v1::ProviderProfile> {
    let root = load(&p.yaml).ok_or(fail("yaml"))?;
    let out = profile(&root)?;
    if out.id.is_empty() || out.id != p.id {
        return Err(fail("id"));
    }
    Ok(out)
}

fn entries<'a>(n: &'a Node, what: &'static str) -> R<&'a [(String, Node)]> {
    match n {
        Node::Map(e) => Ok(e),
        _ => Err(fail(what)),
    }
}

fn items<'a>(n: &'a Node, what: &'static str) -> R<&'a [Node]> {
    match n {
        Node::Seq(v) => Ok(v),
        _ => Err(fail(what)),
    }
}

fn text(n: &Node) -> R<String> {
    match n {
        Node::Str(s) => Ok(s.clone()),
        _ => Err(fail("value is not a string")),
    }
}

fn texts(n: &Node) -> R<Vec<String>> {
    items(n, "value is not a list")?.iter().map(text).collect()
}

fn flag(n: &Node) -> R<bool> {
    match text(n)?.as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(fail("value is not a boolean")),
    }
}

/// Whole seconds as a `Duration`.
fn seconds(n: &Node) -> R<prost_types::Duration> {
    let s: u32 = text(n)?.parse().map_err(|_| fail("duration"))?;
    Ok(prost_types::Duration {
        seconds: i64::from(s),
        nanos: 0,
    })
}

/// The enum value `<prefix><NAME>` of a lower-snake-case YAML name; `unspecified` is refused.
fn by_name<E>(n: &Node, prefix: &str, from: fn(&str) -> Option<E>, what: &'static str) -> R<E> {
    let s = text(n)?;
    let snake = s
        .bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_');
    if !snake || s.is_empty() || s == "unspecified" {
        return Err(fail(what));
    }
    from(&format!("{prefix}{}", s.to_ascii_uppercase())).ok_or(fail(what))
}

fn profile(root: &Node) -> R<v1::ProviderProfile> {
    let mut p = v1::ProviderProfile::default();
    for (k, v) in entries(root, "profile is not a map")? {
        match k.as_str() {
            "id" => p.id = text(v)?,
            "display_name" => p.display_name = text(v)?,
            "description" => p.description = text(v)?,
            "category" => {
                let c = by_name(
                    v,
                    "PROVIDER_PROFILE_CATEGORY_",
                    v1::ProviderProfileCategory::from_str_name,
                    "category",
                )?;
                p.category = c.into();
            }
            "inference_capable" => p.inference_capable = flag(v)?,
            "annotations" => {
                for (ak, av) in entries(v, "annotations is not a map")? {
                    p.annotations.insert(ak.clone(), text(av)?);
                }
            }
            "credentials" => {
                let list = items(v, "credentials is not a list")?;
                p.credentials = list.iter().map(credential).collect::<R<_>>()?;
            }
            "endpoints" => {
                let list = items(v, "endpoints is not a list")?;
                p.endpoints = list.iter().map(endpoint).collect::<R<_>>()?;
            }
            "binaries" => {
                let list = items(v, "binaries is not a list")?;
                p.binaries = list.iter().map(binary).collect::<R<_>>()?;
            }
            _ => return Err(fail("unknown profile key")),
        }
    }
    Ok(p)
}

fn credential(n: &Node) -> R<v1::ProviderProfileCredential> {
    let mut c = v1::ProviderProfileCredential::default();
    for (k, v) in entries(n, "credential is not a map")? {
        match k.as_str() {
            "name" => c.name = text(v)?,
            "description" => c.description = text(v)?,
            "env_vars" => c.env_vars = texts(v)?,
            "required" => c.required = flag(v)?,
            "auth_style" => c.auth_style = text(v)?,
            "header_name" => c.header_name = text(v)?,
            "query_param" => c.query_param = text(v)?,
            "stable_placeholder" => c.stable_placeholder = flag(v)?,
            "refresh" => c.refresh = Some(refresh(v)?),
            _ => return Err(fail("unknown credential key")),
        }
    }
    Ok(c)
}

fn refresh(n: &Node) -> R<v1::ProviderCredentialRefresh> {
    let mut r = v1::ProviderCredentialRefresh::default();
    for (k, v) in entries(n, "refresh is not a map")? {
        match k.as_str() {
            "strategy" => {
                let s = by_name(
                    v,
                    "PROVIDER_CREDENTIAL_REFRESH_STRATEGY_",
                    v1::ProviderCredentialRefreshStrategy::from_str_name,
                    "strategy",
                )?;
                r.strategy = s.into();
            }
            "token_url" => r.token_url = text(v)?,
            "scopes" => r.scopes = texts(v)?,
            "refresh_before_seconds" => r.refresh_before = Some(seconds(v)?),
            "max_lifetime_seconds" => r.max_lifetime = Some(seconds(v)?),
            "material" => {
                let list = items(v, "material is not a list")?;
                r.material = list.iter().map(material).collect::<R<_>>()?;
            }
            "additional_outputs" => {
                let list = items(v, "additional_outputs is not a list")?;
                r.additional_outputs = list.iter().map(output).collect::<R<_>>()?;
            }
            _ => return Err(fail("unknown refresh key")),
        }
    }
    Ok(r)
}

fn material(n: &Node) -> R<v1::ProviderCredentialRefreshMaterial> {
    let mut m = v1::ProviderCredentialRefreshMaterial::default();
    for (k, v) in entries(n, "material is not a map")? {
        match k.as_str() {
            "name" => m.name = text(v)?,
            "required" => m.required = flag(v)?,
            "secret" => m.secret = flag(v)?,
            _ => return Err(fail("unknown material key")),
        }
    }
    Ok(m)
}

fn output(n: &Node) -> R<v1::ProviderCredentialRefreshOutput> {
    let mut o = v1::ProviderCredentialRefreshOutput::default();
    for (k, v) in entries(n, "additional output is not a map")? {
        match k.as_str() {
            "output" => o.output = text(v)?,
            "credential" => o.credential = text(v)?,
            _ => return Err(fail("unknown additional output key")),
        }
    }
    Ok(o)
}

fn endpoint(n: &Node) -> R<sb::NetworkEndpoint> {
    let mut e = sb::NetworkEndpoint::default();
    for (k, v) in entries(n, "endpoint is not a map")? {
        match k.as_str() {
            "host" => e.host = text(v)?,
            "port" => {
                let port: u16 = text(v)?.parse().map_err(|_| fail("port"))?;
                e.port = u32::from(port);
            }
            "path" => e.path = text(v)?,
            "protocol" => e.protocol = text(v)?,
            "access" => {
                let a = match text(v)?.as_str() {
                    "read-only" => sb::NetworkAccessPreset::ReadOnly,
                    "read-write" => sb::NetworkAccessPreset::ReadWrite,
                    "full" => sb::NetworkAccessPreset::Full,
                    _ => return Err(fail("access")),
                };
                e.access = a.into();
            }
            "enforcement" => {
                let m = match text(v)?.as_str() {
                    "enforce" => sb::NetworkEnforcementMode::Enforce,
                    "audit" => sb::NetworkEnforcementMode::Audit,
                    _ => return Err(fail("enforcement")),
                };
                e.enforcement = m.into();
            }
            "allowed_ips" => e.allowed_ips = texts(v)?,
            _ => return Err(fail("unknown endpoint key")),
        }
    }
    Ok(e)
}

fn binary(n: &Node) -> R<sb::NetworkBinary> {
    let mut b = sb::NetworkBinary::default();
    for (k, v) in entries(n, "binary is not a map")? {
        match k.as_str() {
            "path" => b.path = text(v)?,
            _ => return Err(fail("unknown binary key")),
        }
    }
    Ok(b)
}

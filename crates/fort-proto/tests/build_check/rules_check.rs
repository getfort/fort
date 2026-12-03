//! RBAC-003: every RPC declares a valid `(fort.v1.permission)` and `(fort.v1.scope)` (design/06
//! §2.6). Shared by `build.rs`, which fails the build on any error, and the `rbac_003` tests
//! (not a test target itself: cargo builds only `tests/*.rs`).

use std::fmt::Write as _;

use prost_reflect::{
    DescriptorPool, DynamicMessage, ExtensionDescriptor, Kind, MessageDescriptor, MethodDescriptor,
    ReflectMessage,
};

/// The only methods that may declare `none` (no authentication).
const NONE_ALLOWED: &[&str] = &[
    "fort.v1.SystemService.Health",
    "fort.v1.SystemService.GetAuthConfig",
];
/// The only methods that may declare `authenticated` (design/06 §2.3; handlers check the rest).
const AUTHENTICATED_ALLOWED: &[&str] = &[
    "fort.v1.IdentityService.WhoAmI",
    "fort.v1.IdentityService.LinkSlackUser",
    "fort.v1.IdentityService.UnlinkSlackUser",
];
/// The only method whose handler authorises per diff (RBAC-005).
const DEFERRED_ALLOWED: &[&str] = &[
    "fort.v1.PolicyService.ApplyBundle",
    "fort.v1.PolicyService.BeginApplyStepUp",
    "fort.v1.PolicyService.GetApplyStepUp",
    "fort.v1.PolicyService.CancelApplyStepUp",
];
/// Scope sources that take no request field.
const NO_FIELD: &[&str] = &[
    "SCOPE_SOURCE_NONE",
    "SCOPE_SOURCE_GLOBAL",
    "SCOPE_SOURCE_DEFERRED",
];
/// Scope sources a global-only permission (RBAC-009) may use: global, a list (all projects or
/// none), and the role-binding RPCs' binding scope (design/06 §2.3).
const GLOBAL_ONLY_SOURCES: &[&str] = &[
    "SCOPE_SOURCE_GLOBAL",
    "SCOPE_SOURCE_LIST",
    "SCOPE_SOURCE_BINDING",
    "SCOPE_SOURCE_ROLE_BINDING_ID",
];
/// The scope sources whose field is optional: a list filter, and a project that falls back to
/// global scope when unset.
const OPTIONAL_FIELD: &[&str] = &["SCOPE_SOURCE_LIST", "SCOPE_SOURCE_PROJECT_OR_GLOBAL"];
const SCOPE_PREFIX: &str = "SCOPE_SOURCE_";

/// One RPC's checked rule, before rendering into `permissions.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// gRPC path, e.g. `/fort.v1.AgentService/GetAgent`.
    pub path: String,
    /// `none`, `authenticated` or a catalogue permission (`step_up` never passes the check).
    pub permission: String,
    /// `ScopeSource` value name, e.g. `SCOPE_SOURCE_AGENT`.
    pub source: String,
    /// Dotted path of the request's string field; empty when the source takes none.
    pub field: String,
    /// Fully qualified request message.
    pub request_type: String,
    /// Whether the method is client streaming (the scope is read from the first message).
    pub client_streaming: bool,
}

/// Checks every method of every service in `pool`. `catalogue` holds each permission's text and
/// whether it is global-only (RBAC-009), from `fort_core::identity::Permission::ALL`. Errors name the method (`package.Service.Method`).
pub fn check(pool: &DescriptorPool, catalogue: &[(&str, bool)]) -> Result<Vec<Rule>, Vec<String>> {
    let (Some(perm_ext), Some(scope_ext)) = (
        pool.get_extension_by_name("fort.v1.permission"),
        pool.get_extension_by_name("fort.v1.scope"),
    ) else {
        return Err(vec!["fort/v1/options.proto (fort.v1.permission, fort.v1.scope) is not in the descriptor set".to_owned()]);
    };
    let mut rules = Vec::new();
    let mut errors = Vec::new();
    for service in pool.services() {
        for method in service.methods() {
            match method_rule(&method, &perm_ext, &scope_ext, catalogue) {
                Ok(rule) => rules.push(rule),
                Err(problems) => errors.extend(
                    problems
                        .into_iter()
                        .map(|p| format!("{}: {p}", method.full_name())),
                ),
            }
        }
    }
    if errors.is_empty() {
        rules.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(rules)
    } else {
        Err(errors)
    }
}

fn method_rule(
    method: &MethodDescriptor,
    perm_ext: &ExtensionDescriptor,
    scope_ext: &ExtensionDescriptor,
    catalogue: &[(&str, bool)],
) -> Result<Rule, Vec<String>> {
    let options = method.options();
    let name = method.full_name();
    let mut problems = Vec::new();
    let permission = permission_of(&options, perm_ext, name, catalogue)
        .map_err(|p| problems.push(p))
        .ok();
    let scope = scope_of(&options, scope_ext, name)
        .map_err(|p| problems.push(p))
        .ok();
    if let (Some(permission), Some((source, field))) = (&permission, &scope) {
        problems.extend(pairing(permission, source));
        problems.extend(global_only_problem(permission, source, catalogue));
        problems.extend(field_problem(source, field, &method.input()));
    }
    match (permission, scope) {
        (Some(permission), Some((source, field))) if problems.is_empty() => Ok(Rule {
            path: format!("/{}/{}", method.parent_service().full_name(), method.name()),
            permission,
            source,
            field,
            request_type: method.input().full_name().to_owned(),
            client_streaming: method.is_client_streaming(),
        }),
        _ => Err(problems),
    }
}

fn permission_of(
    options: &DynamicMessage,
    ext: &ExtensionDescriptor,
    method: &str,
    catalogue: &[(&str, bool)],
) -> Result<String, String> {
    if !options.has_extension(ext) {
        return Err("missing option (fort.v1.permission)".to_owned());
    }
    let value = options.get_extension(ext);
    let text = value.as_str().unwrap_or_default();
    match text {
        "step_up" => Err("permission `step_up` is reserved; no v0 RPC may declare it".to_owned()),
        "none" if !NONE_ALLOWED.contains(&method) => {
            Err("permission `none` is allowed only on SystemService.Health and SystemService.GetAuthConfig".to_owned())
        }
        "authenticated" if !AUTHENTICATED_ALLOWED.contains(&method) => Err(
            "permission `authenticated` is allowed only on WhoAmI, LinkSlackUser and UnlinkSlackUser"
                .to_owned(),
        ),
        "none" | "authenticated" => Ok(text.to_owned()),
        _ if catalogue.iter().any(|(t, _)| *t == text) => Ok(text.to_owned()),
        _ => Err(format!("permission `{text}` is not in the catalogue")),
    }
}

fn scope_of(
    options: &DynamicMessage,
    ext: &ExtensionDescriptor,
    method: &str,
) -> Result<(String, String), String> {
    if !options.has_extension(ext) {
        return Err("missing option (fort.v1.scope)".to_owned());
    }
    let value = options.get_extension(ext);
    let rule = value
        .as_message()
        .ok_or("option (fort.v1.scope) is not a ScopeRule")?;
    let source_field = rule
        .descriptor()
        .get_field_by_name("source")
        .ok_or("ScopeRule has no `source`")?;
    let Kind::Enum(sources) = source_field.kind() else {
        return Err("ScopeRule.source is not an enum".to_owned());
    };
    let number = rule
        .get_field(&source_field)
        .as_enum_number()
        .unwrap_or_default();
    let source = sources
        .get_value(number)
        .map(|v| v.name().to_owned())
        .unwrap_or_default();
    if source.is_empty() || source == "SCOPE_SOURCE_UNSPECIFIED" {
        return Err(format!(
            "scope source `{source}` ({number}) is not a valid ScopeSource"
        ));
    }
    if source == "SCOPE_SOURCE_DEFERRED" && !DEFERRED_ALLOWED.contains(&method) {
        return Err(
            "scope SCOPE_SOURCE_DEFERRED is allowed only on PolicyService.ApplyBundle and the apply step-up RPCs".to_owned(),
        );
    }
    let field = rule
        .get_field_by_name("field")
        .and_then(|f| f.as_str().map(str::to_owned))
        .unwrap_or_default();
    Ok((source, field))
}

/// RBAC-009: a global-only permission is checked where only a global binding can grant it,
/// never at an object's project. These are the sources design/06 §2.3 gives such RPCs.
fn global_only_problem(
    permission: &str,
    source: &str,
    catalogue: &[(&str, bool)],
) -> Option<String> {
    let global_only = catalogue.iter().any(|(t, g)| *g && *t == permission);
    (global_only && !GLOBAL_ONLY_SOURCES.contains(&source)).then(|| {
        format!("permission `{permission}` is global-only (RBAC-009) and cannot use scope {source}")
    })
}

/// `SCOPE_SOURCE_NONE` goes with exactly the permissions that need no scope.
fn pairing(permission: &str, source: &str) -> Option<String> {
    let scopeless = matches!(permission, "none" | "authenticated");
    (scopeless != (source == "SCOPE_SOURCE_NONE"))
        .then(|| format!("permission `{permission}` cannot use scope {source} (SCOPE_SOURCE_NONE iff none or authenticated)"))
}

fn field_problem(source: &str, field: &str, request: &MessageDescriptor) -> Option<String> {
    if NO_FIELD.contains(&source) {
        return (!field.is_empty())
            .then(|| format!("scope {source} takes no field, found `{field}`"));
    }
    if field.is_empty() {
        return (!OPTIONAL_FIELD.contains(&source))
            .then(|| format!("scope {source} needs a request field"));
    }
    resolve_string_field(request, field).err()
}

/// `field` must name a singular `string` field, reached through singular message fields.
fn resolve_string_field(request: &MessageDescriptor, field: &str) -> Result<(), String> {
    let mut message = request.clone();
    let mut segments = field.split('.').peekable();
    while let Some(segment) = segments.next() {
        let Some(f) = message.get_field_by_name(segment) else {
            return Err(format!(
                "scope field `{field}`: {} has no field `{segment}`",
                message.full_name()
            ));
        };
        if f.is_list() || f.is_map() {
            return Err(format!("scope field `{field}`: `{segment}` is repeated"));
        }
        match (f.kind(), segments.peek().is_some()) {
            (Kind::Message(next), true) => message = next,
            (Kind::String, false) => return Ok(()),
            _ => {
                return Err(format!(
                    "scope field `{field}` is not a string field of {}",
                    request.full_name()
                ));
            }
        }
    }
    Err(format!("scope field `{field}` is empty"))
}

/// Renders `permissions.rs`. `variants` maps each catalogue text to its `Permission` variant.
pub fn render(rules: &[Rule], variants: &[(&str, String)]) -> Result<String, String> {
    let mut out = String::from(
        "//! @generated by fort-proto/build.rs from proto/fort/v1 (RBAC-003, design/06 §2.6). Do not\n\
         //! edit: `FORT_PROTO_BLESS=1 cargo build -p fort-proto` rewrites it, and the build fails while\n\
         //! it differs from the protos.\n\n\
         use fort_core::identity::Permission;\n\n\
         use crate::rules::{MethodRule, RulePermission, RuleScope};\n\
         use crate::v1::ScopeSource;\n\n\
         /// Every RPC of `fort.v1` with its permission and scope, ordered by path.\n\
         pub static METHOD_RULES: &[MethodRule] = &[\n",
    );
    for rule in rules {
        let permission = match rule.permission.as_str() {
            "none" => "RulePermission::None".to_owned(),
            "authenticated" => "RulePermission::Authenticated".to_owned(),
            text => {
                let variant = variants.iter().find(|(t, _)| *t == text).map(|(_, v)| v);
                format!(
                    "RulePermission::Perm(Permission::{})",
                    variant.ok_or(format!("no variant for `{text}`"))?
                )
            }
        };
        let source = upper_camel(
            rule.source
                .strip_prefix(SCOPE_PREFIX)
                .unwrap_or(&rule.source),
        );
        let _ = writeln!(
            out,
            "    MethodRule {{ path: {:?}, permission: {permission}, scope: RuleScope {{ source: ScopeSource::{source}, field: {:?} }}, request_type: {:?}, client_streaming: {} }},",
            rule.path, rule.field, rule.request_type, rule.client_streaming,
        );
    }
    out.push_str("];\n");
    Ok(out)
}

/// `STEP_UP_CHALLENGE` -> `StepUpChallenge` (prost's enum variant naming).
fn upper_camel(screaming: &str) -> String {
    screaming
        .split('_')
        .map(|word| {
            let mut chars = word.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_ascii_uppercase().to_string() + &chars.as_str().to_ascii_lowercase()
            })
        })
        .collect()
}

//! The gateway's own lint of the profiles Fort serves (M10c E6): `LintProviderProfiles`, a read,
//! so no intent and no op. It returns the ids of the rejected profiles and, so fortd can log why
//! (SPA-493), one finding per rejecting diagnostic: profile id, field, severity and the gateway's
//! message. A profile has no secrets, so the text is safe to log.
//! Fail closed: any diagnostic that is not a warning rejects its profile, and one that names no
//! profile sent, or `valid: false` with no diagnostic at all, rejects every profile.
//! One answer is not a defect of the profile and is skipped: for a profile this lint sent, an
//! error on field `id` that says, word for word, that the profile "is managed by source
//! 'interceptor/fort' and cannot be overwritten" (observed on OpenShell v0.1.5). Fort serves
//! those profiles itself, so the gateway will not take them again as an import candidate.
//! Anything else, including that text for another source, still rejects.

use std::collections::BTreeSet;

use fort_core::provider::RenderedProfile;
use fort_core::runtime::RuntimeError;

use super::OpenShellRuntime;
use super::retry::{Call, run};
use super::workspace::rejected;
use crate::pb::openshell::v1;
use crate::profiles::to_proto::convert;

/// The severities that do not reject a profile; any other (`error`, empty, unknown) does.
const BENIGN: [&str; 2] = ["warning", "info"];

/// The profile source the gateway names for the profiles Fort serves: `interceptor/` and the
/// `name` of the `provider_profile_sources` entry fortd renders for the gateway (a test ties the
/// two together).
pub const FORT_PROFILE_SOURCE: &str = "interceptor/fort";

/// One reason a profile, or every profile, was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintFinding {
    /// The profile the gateway named; empty when it named none (or sent none).
    pub profile_id: String,
    /// The profile field the gateway named.
    pub field: String,
    /// The gateway's severity word.
    pub severity: String,
    /// The gateway's message about the profile (no secrets: a profile has none).
    pub message: String,
}

/// What the gateway said about a set of profiles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileLint {
    /// Whether the gateway keeps `stable_placeholder` (older gateways silently drop it).
    pub supports_stable_placeholder: bool,
    /// The ids of profiles with an error diagnostic, sorted.
    pub rejected: Vec<String>,
    /// Why, one finding per rejecting diagnostic, in the gateway's order.
    pub findings: Vec<LintFinding>,
}

impl OpenShellRuntime {
    /// `LintProviderProfiles` over `profiles` as platform profiles; a profile that does not
    /// convert is `Rejected` and nothing is sent.
    pub async fn lint_profiles(
        &self,
        profiles: &[RenderedProfile],
    ) -> Result<ProfileLint, RuntimeError> {
        let items = profiles
            .iter()
            .map(|p| {
                let profile = convert(p).map_err(|e| rejected("INVALID_ARGUMENT", e.what))?;
                Ok(v1::ProviderProfileImportItem {
                    profile: Some(profile),
                    source: p.id.clone(),
                })
            })
            .collect::<Result<Vec<_>, RuntimeError>>()?;
        let req = v1::LintProviderProfilesRequest {
            workspace_scope: None,
            profiles: items,
        };
        let call = Call::read(self, "LintProviderProfiles", "platform".to_owned());
        let resp = run(self, &call, |mut c| {
            let r = req.clone();
            async move { c.lint_provider_profiles(r).await }
        })
        .await?;
        Ok(verdict(profiles, &resp))
    }
}

/// The exact answer the gateway gives for a profile a source manages.
fn managed_message(id: &str) -> String {
    format!(
        "provider profile '{id}' is managed by source '{FORT_PROFILE_SOURCE}' and cannot be overwritten"
    )
}

/// Whether `d` is that answer for a profile this lint sent: nothing else is skipped.
fn is_managed_answer(d: &v1::ProviderProfileDiagnostic, sent: &BTreeSet<&str>) -> bool {
    sent.contains(d.profile_id.as_str())
        && d.field == "id"
        && d.severity.eq_ignore_ascii_case("error")
        && d.message == managed_message(&d.profile_id)
}

fn finding(d: &v1::ProviderProfileDiagnostic) -> LintFinding {
    LintFinding {
        profile_id: d.profile_id.clone(),
        field: d.field.clone(),
        severity: d.severity.clone(),
        message: d.message.clone(),
    }
}

/// The ids `resp` rejects among `profiles`, and why (see the module doc).
pub(super) fn verdict(
    profiles: &[RenderedProfile],
    resp: &v1::LintProviderProfilesResponse,
) -> ProfileLint {
    let sent: BTreeSet<&str> = profiles.iter().map(|p| p.id.as_str()).collect();
    let mut bad = BTreeSet::new();
    let mut findings = Vec::new();
    let mut unattributed = false;
    let mut skipped_managed = false;
    let errors = resp
        .diagnostics
        .iter()
        .filter(|d| !BENIGN.iter().any(|b| d.severity.eq_ignore_ascii_case(b)));
    for d in errors {
        if is_managed_answer(d, &sent) {
            skipped_managed = true;
            continue;
        }
        match sent.get(d.profile_id.as_str()) {
            Some(id) => {
                bad.insert(*id);
            }
            None => unattributed = true,
        }
        findings.push(finding(d));
    }
    // `valid: false` with nothing to explain it rejects everything; the skipped managed answers
    // do explain it.
    let silent = !resp.valid && bad.is_empty() && !skipped_managed;
    if silent {
        findings.push(LintFinding {
            profile_id: String::new(),
            field: "valid".to_owned(),
            severity: "error".to_owned(),
            message: "the gateway answered valid=false without a diagnostic".to_owned(),
        });
    }
    if unattributed || silent {
        bad = sent;
    }
    ProfileLint {
        supports_stable_placeholder: resp.supports_stable_placeholder,
        rejected: bad.into_iter().map(str::to_owned).collect(),
        findings,
    }
}

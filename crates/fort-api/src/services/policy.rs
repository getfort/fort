//! `PolicyService`: validate, diff, apply and explain (design/01, design/16; bodies M08h, M16a).
//! The four reads take an optional project (SPA-621): unset, `policy:read` is checked at global
//! scope and the answer covers every file; set, the answer keeps that project's files and
//! changes ([`super::policy_scope`]). Decision C filters `ApplyBundle` per `policy:apply`.

use std::sync::Arc;

use fort_core::policy_ir::{Outcome, PolicyIr, RepoPath, RuleId, RuleIr};
use fort_core::{ActorRef, BundleHash};
use fort_proto::v1::policy_service_server::PolicyService;
use fort_proto::v1::{
    ApplyBundleRequest, ApplyBundleResponse, BeginApplyStepUpRequest, BeginApplyStepUpResponse,
    BundleFormat, BundleSource as ProtoBundleSource, CancelApplyStepUpRequest,
    CancelApplyStepUpResponse, DiffBundleRequest, DiffBundleResponse, ExplainAgentRequest,
    ExplainAgentResponse, GetActiveBundleRequest, GetActiveBundleResponse, GetApplyStepUpRequest,
    GetApplyStepUpResponse, GetRuleRequest, GetRuleResponse, PrincipalKind, PrincipalRef,
    ValidateBundleRequest, ValidateBundleResponse,
};
use fort_store::types::{ActiveBundle, StoredBundle};
use fort_warden_policy::yaml::{self, Value};
use fort_warden_policy::{BundleSource, Compiled, Diagnostic, canonical_bundle, compile, diff};
use tonic::{Request, Response, Status};

use super::apply_changes::{agent_effects, compare};
use super::apply_env::{candidate_projects, server_env};
use super::apply_stepup::ApplyStepUpApi;
use super::not_implemented;
use super::policy_scope::{check_rule, counts, invalid, keep_diagnostics, keep_diff, read_scope};
use super::state::Services;
use crate::convert::common::ts;
use crate::convert::diff::{diagnostics, to_proto};
use crate::error::ApiError;

/// The handlers.
#[derive(Clone, Debug, Default)]
pub struct PolicyServiceApi {
    services: Option<Arc<Services>>,
    apply_step_up: Option<ApplyStepUpApi>,
}

impl PolicyServiceApi {
    /// The handlers over `services` (`None`: every M08h RPC answers `UNIMPLEMENTED`, as before)
    /// and the apply step-up handlers (`None`: those three RPCs answer `UNAVAILABLE`, so
    /// nothing begins without the approval service's shared limits).
    pub(crate) fn new(
        services: Option<Arc<Services>>,
        apply_step_up: Option<ApplyStepUpApi>,
    ) -> Self {
        Self {
            services,
            apply_step_up,
        }
    }

    /// The apply step-up handlers; unwired, they fail closed and say the service is not up.
    fn step_up(&self) -> Result<&ApplyStepUpApi, ApiError> {
        self.apply_step_up.as_ref().ok_or(ApiError::ShuttingDown)
    }
}

/// The archive of a well-formed bundle source: `TAR` only (decision B).
pub(crate) fn tar_of(bundle: Option<ProtoBundleSource>) -> Result<Vec<u8>, ApiError> {
    let b = bundle.ok_or_else(|| ApiError::invalid("bundle", "is required"))?;
    match BundleFormat::try_from(b.format) {
        Ok(BundleFormat::Tar) => Ok(b.archive),
        _ => Err(ApiError::invalid(
            "bundle.format",
            "bundle format not supported",
        )),
    }
}

/// The active bundle, its stored row and its IR; `None` when nothing is applied yet.
pub(crate) async fn active(
    s: &Services,
) -> Result<Option<(ActiveBundle, StoredBundle, PolicyIr)>, ApiError> {
    let Some(a) = s.deps.bundles.active(&s.deps.org).await? else {
        return Ok(None);
    };
    // The active row's bundle is always stored (an FK); a miss is a broken store.
    let stored = s
        .deps
        .bundles
        .get(&a.bundle_hash)
        .await?
        .ok_or(ApiError::Internal)?;
    let ir = decode_ir(&stored)?;
    Ok(Some((a, stored, ir)))
}

/// A stored bundle's IR; one that does not decode is `INTERNAL`, never a guess.
pub(crate) fn decode_ir(stored: &StoredBundle) -> Result<PolicyIr, ApiError> {
    serde_json::from_str(&stored.ir_json).map_err(|_| {
        tracing::debug!(bundle = %stored.hash, "stored IR does not decode");
        ApiError::Internal
    })
}

/// Runs `f` on a blocking thread; a task that panics or is cancelled is `INTERNAL`.
pub(crate) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| ApiError::Internal)
}

/// Compiles `tar` against the server environment, on a blocking thread.
pub(crate) async fn compile_tar(
    s: &Services,
    active: Option<&PolicyIr>,
    tar: Vec<u8>,
) -> Result<Result<Compiled, Vec<Diagnostic>>, ApiError> {
    let (tar, names) = blocking(move || {
        let names = candidate_projects(&tar);
        (tar, names)
    })
    .await?;
    let env = server_env(s, active, &names).await?;
    blocking(move || compile(&BundleSource::Tar(tar), &env)).await
}

/// An IR with no projects, the `from` side of a first diff.
fn empty_like(ir: &PolicyIr) -> PolicyIr {
    PolicyIr {
        ir_version: ir.ir_version,
        source_schema_version: ir.source_schema_version,
        compiler_version: ir.compiler_version.clone(),
        bundle_hash: ir.bundle_hash,
        ir_hash: ir.ir_hash,
        projects: std::collections::BTreeMap::new(),
    }
}

/// The first copy of rule `id` in the IR: a ruleset rule is expanded into every access that
/// uses it, and every copy comes from the same declaration.
pub(crate) fn find_rule<'a>(ir: &'a PolicyIr, id: &RuleId) -> Option<&'a RuleIr> {
    ir.projects
        .values()
        .flat_map(|p| p.agents.values())
        .flat_map(|a| a.tool_access.values())
        .flat_map(|t| t.rules.iter())
        .find(|r| r.id == *id)
}

/// A rule as `GetRule` answers it, without the bundle hash.
struct FoundRule {
    outcome: String,
    reason: String,
    description: String,
    file: String,
    line: u32,
}

impl FoundRule {
    fn of(r: &RuleIr) -> Self {
        Self {
            outcome: outcome_name(r.outcome).to_owned(),
            reason: r
                .reason
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default(),
            description: r.description.clone(),
            file: r.source.file.to_string(),
            line: r.source.line,
        }
    }
}

const fn outcome_name(o: Outcome) -> &'static str {
    match o {
        Outcome::Allow => "allow",
        Outcome::Ask => "ask",
        Outcome::Deny => "deny",
    }
}

/// A `<project>/rulesets/<ruleset>#<id>` rule no agent uses, so absent from the IR, read from
/// the stored source. The bundle compiled when it was stored, so its YAML is valid: a parse
/// failure or an unexpected shape is `INTERNAL`.
fn find_source_rule(stored: &StoredBundle, id: &RuleId) -> Result<Option<FoundRule>, ApiError> {
    let Some((path, rule)) = id.as_str().split_once('#') else {
        return Ok(None);
    };
    let [project, "rulesets", ruleset] = path.split('/').collect::<Vec<_>>()[..] else {
        return Ok(None);
    };
    let file = format!("projects/{project}/rulesets/{ruleset}.yaml");
    let canonical = canonical_bundle(&BundleSource::Tar(stored.source_tar.clone()))
        .map_err(|_| ApiError::Internal)?;
    let Some(f) = canonical.files.iter().find(|f| f.path.as_str() == file) else {
        return Ok(None);
    };
    let path = RepoPath::new(file.clone()).map_err(|_| ApiError::Internal)?;
    let doc = yaml::parse(&path, &f.content).map_err(|_| ApiError::Internal)?;
    let Some(Value::Seq(rules)) = doc.value.get("rules").map(|r| &r.value) else {
        return Err(ApiError::Internal);
    };
    let text = |v: &Value, key: &str| match v.get(key).map(|x| &x.value) {
        Some(Value::String(s)) => Ok(s.clone()),
        None => Ok(String::new()),
        Some(_) => Err(ApiError::Internal),
    };
    for entry in rules {
        if text(&entry.value, "id")? != rule {
            continue;
        }
        let outcome = text(&entry.value, "outcome")?;
        if !matches!(outcome.as_str(), "allow" | "ask" | "deny") {
            return Err(ApiError::Internal);
        }
        return Ok(Some(FoundRule {
            outcome,
            reason: text(&entry.value, "reason")?,
            description: text(&entry.value, "description")?,
            file,
            line: entry.span.start.line,
        }));
    }
    Ok(None)
}

/// `sha256:<hex>` (or the bare hex) as a bundle hash.
pub(crate) fn parse_hash(field: &str, s: &str) -> Result<BundleHash, ApiError> {
    s.strip_prefix("sha256:")
        .unwrap_or(s)
        .parse()
        .map_err(|_| ApiError::invalid(field, "must be sha256:<64 lowercase hex>"))
}

/// An actor as a `PrincipalRef`. Whether a principal is a user or a service account is not
/// recorded on the apply, so its kind is left unspecified.
fn principal_ref(a: &ActorRef) -> PrincipalRef {
    let (id, kind) = if let Some(p) = a.principal_id() {
        (p.to_string(), PrincipalKind::Unspecified)
    } else if a.is_system() {
        (String::new(), PrincipalKind::System)
    } else if a.as_str().starts_with("break-glass:") {
        (String::new(), PrincipalKind::LocalAdmin)
    } else {
        (String::new(), PrincipalKind::Unspecified)
    };
    PrincipalRef {
        id,
        kind: kind.into(),
        display: a.to_string(),
    }
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl PolicyServiceApi {
    async fn validate(
        s: &Services,
        req: ValidateBundleRequest,
    ) -> Result<ValidateBundleResponse, ApiError> {
        let tar = tar_of(req.bundle)?;
        let scope = read_scope(s, &req.project).await?;
        let current = active(s).await?;
        let found = compile_tar(s, current.as_ref().map(|(_, _, ir)| ir), tar).await?;
        // An invalid policy is an answer here, never an RPC error.
        let (ok, bundle_hash, all) = match found {
            Ok(c) => (true, c.ir.bundle_hash.prefixed(), diagnostics(&c.warnings)),
            // A failed compile always carries an error; `ok` stays false either way.
            Err(d) => (false, String::new(), diagnostics(&d)),
        };
        let (diagnostics, hidden_diagnostics) = keep_diagnostics(scope.as_ref(), all);
        Ok(ValidateBundleResponse {
            ok,
            bundle_hash,
            diagnostics,
            hidden_diagnostics,
        })
    }

    async fn diff(s: &Services, req: DiffBundleRequest) -> Result<DiffBundleResponse, ApiError> {
        let tar = tar_of(req.bundle)?;
        let scope = read_scope(s, &req.project).await?;
        let current = active(s).await?;
        let from = current.as_ref().map(|(_, _, ir)| ir);
        let c = compile_tar(s, from, tar)
            .await?
            .map_err(|d| invalid(scope.as_ref(), diagnostics(&d)))?;
        let report = match from {
            Some(ir) => diff(ir, &c.ir),
            None => diff(&empty_like(&c.ir), &c.ir),
        };
        let landlock = super::apply_env::landlock(&s.config);
        let effects = agent_effects(&compare(from, &c.ir, landlock)?);
        let (warnings, hidden_diagnostics) =
            keep_diagnostics(scope.as_ref(), diagnostics(&c.warnings));
        Ok(DiffBundleResponse {
            active_bundle_hash: current
                .as_ref()
                .map(|(a, _, _)| a.bundle_hash.prefixed())
                .unwrap_or_default(),
            bundle_hash: c.ir.bundle_hash.prefixed(),
            diff: Some(keep_diff(scope.as_ref(), to_proto(&report, &effects))),
            diagnostics: warnings,
            hidden_diagnostics,
        })
    }

    async fn active_bundle(
        s: &Services,
        req: GetActiveBundleRequest,
    ) -> Result<GetActiveBundleResponse, ApiError> {
        if req.include_source && !req.project.is_empty() {
            return Err(ApiError::invalid(
                "include_source",
                "needs project unset: the source holds every project's files",
            ));
        }
        let scope = read_scope(s, &req.project).await?;
        let (a, stored, ir) = active(s).await?.ok_or(ApiError::NotFound)?;
        // The activating apply is always stored; a miss is a broken store.
        let apply = s
            .deps
            .bundles
            .get_apply(a.apply_id)
            .await?
            .ok_or(ApiError::Internal)?;
        let (projects, agents, servers) = counts(&ir, scope.as_ref());
        Ok(GetActiveBundleResponse {
            bundle_hash: stored.hash.prefixed(),
            schema_version: stored.schema_version,
            engine_id: stored.engine_id.to_string(),
            applied_by: Some(principal_ref(&apply.applied_by)),
            applied_time: Some(ts(a.activated_at)),
            apply_id: a.apply_id.to_string(),
            source: req.include_source.then(|| ProtoBundleSource {
                format: BundleFormat::Tar.into(),
                archive: stored.source_tar.clone(),
            }),
            project_count: count(projects),
            agent_count: count(agents),
            tool_server_count: count(servers),
        })
    }

    async fn rule(s: &Services, req: GetRuleRequest) -> Result<GetRuleResponse, ApiError> {
        let id = RuleId::new(req.rule_id).map_err(|_| {
            ApiError::invalid(
                "rule_id",
                "must be <project>/(agents|rulesets)/<name>#<rule id>",
            )
        })?;
        check_rule(read_scope(s, &req.project).await?.as_ref(), &id)?;
        let hash = if req.bundle_hash.is_empty() {
            let a = s.deps.bundles.active(&s.deps.org).await?;
            a.ok_or(ApiError::NotFound)?.bundle_hash
        } else {
            parse_hash("bundle_hash", &req.bundle_hash)?
        };
        let stored = s.deps.bundles.get(&hash).await?.ok_or(ApiError::NotFound)?;
        let ir = decode_ir(&stored)?;
        let rule_id = id.to_string();
        let found = match find_rule(&ir, &id) {
            Some(r) => FoundRule::of(r),
            None => blocking(move || find_source_rule(&stored, &id))
                .await??
                .ok_or(ApiError::NotFound)?,
        };
        Ok(GetRuleResponse {
            rule_id,
            outcome: found.outcome,
            reason: found.reason,
            description: found.description,
            source_file: found.file,
            source_line: found.line,
            bundle_hash: hash.prefixed(),
        })
    }
}

#[tonic::async_trait]
impl PolicyService for PolicyServiceApi {
    async fn validate_bundle(
        &self,
        request: Request<ValidateBundleRequest>,
    ) -> Result<Response<ValidateBundleResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("PolicyService.ValidateBundle");
        };
        Ok(Response::new(
            Self::validate(s, request.into_inner()).await?,
        ))
    }

    async fn diff_bundle(
        &self,
        request: Request<DiffBundleRequest>,
    ) -> Result<Response<DiffBundleResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("PolicyService.DiffBundle");
        };
        Ok(Response::new(Self::diff(s, request.into_inner()).await?))
    }

    async fn get_active_bundle(
        &self,
        request: Request<GetActiveBundleRequest>,
    ) -> Result<Response<GetActiveBundleResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("PolicyService.GetActiveBundle");
        };
        Ok(Response::new(
            Self::active_bundle(s, request.into_inner()).await?,
        ))
    }

    async fn get_rule(
        &self,
        request: Request<GetRuleRequest>,
    ) -> Result<Response<GetRuleResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("PolicyService.GetRule");
        };
        Ok(Response::new(Self::rule(s, request.into_inner()).await?))
    }

    async fn explain_agent(
        &self,
        request: Request<ExplainAgentRequest>,
    ) -> Result<Response<ExplainAgentResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("PolicyService.ExplainAgent");
        };
        super::policy_explain::explain_agent(s, request).await
    }

    async fn apply_bundle(
        &self,
        request: Request<ApplyBundleRequest>,
    ) -> Result<Response<ApplyBundleResponse>, Status> {
        let Some(services) = &self.services else {
            return not_implemented("PolicyService.ApplyBundle");
        };
        Ok(Response::new(
            super::apply::apply_bundle(services, request).await?,
        ))
    }

    async fn begin_apply_step_up(
        &self,
        request: Request<BeginApplyStepUpRequest>,
    ) -> Result<Response<BeginApplyStepUpResponse>, Status> {
        Ok(Response::new(self.step_up()?.begin(request).await?))
    }

    async fn get_apply_step_up(
        &self,
        request: Request<GetApplyStepUpRequest>,
    ) -> Result<Response<GetApplyStepUpResponse>, Status> {
        Ok(Response::new(self.step_up()?.get(request).await?))
    }

    async fn cancel_apply_step_up(
        &self,
        request: Request<CancelApplyStepUpRequest>,
    ) -> Result<Response<CancelApplyStepUpResponse>, Status> {
        Ok(Response::new(self.step_up()?.cancel(request).await?))
    }
}

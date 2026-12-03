//! `SystemService`: health, auth config, runtime info, stats and the probe (design/06, design/16;
//! bodies M08h, M16b). `Health` and `GetAuthConfig` run unauthenticated and return public data
//! only: no secret, audience, group rule or step-up parameter of an issuer.

use std::sync::Arc;

use fort_config::auth::{Bearer, OidcIssuer};
use fort_core::AgentId;
use fort_core::approval::StopScope;
use fort_proto::v1::system_service_server::SystemService;
use fort_proto::v1::{
    AuthIssuer, DecisionCounts, ExtensionKind, GetAuthConfigRequest, GetAuthConfigResponse,
    GetRuntimeInfoRequest, GetRuntimeInfoResponse, GetStatsRequest, GetStatsResponse,
    HealthRequest, HealthResponse, RunProbeRequest, RunProbeResponse, RuntimeExtension,
    ServingStatus, StateCount,
};
use tonic::{Request, Response, Status};
use ulid::Ulid;

use super::http::Readiness;
use super::not_implemented;
use super::state::Services;
use super::system_health::writer;
use super::system_stats::counts;
use crate::convert::common::ts;
use crate::error::ApiError;

/// `GetRuntimeInfo.last_error` when `Runtime::info` fails; the error itself is never returned.
const UNREACHABLE: &str = "runtime unreachable";

/// The `SystemService` handlers.
#[derive(Clone, Debug, Default)]
pub struct SystemServiceApi {
    services: Option<Arc<Services>>,
}

impl SystemServiceApi {
    /// The handlers over `services` (`None`: every M08h RPC answers `UNIMPLEMENTED`, as before).
    pub(crate) fn new(services: Option<Arc<Services>>) -> Self {
        Self { services }
    }
}

/// `Health.status` from the readiness channel. A not-ready daemon (a failed health probe, or
/// shutdown, which drops readiness first, design/06 §3.3) is not serving.
fn serving(r: Readiness) -> ServingStatus {
    match r {
        Readiness::Starting => ServingStatus::Starting,
        Readiness::Ready => ServingStatus::Serving,
        Readiness::NotReady(_) => ServingStatus::ShuttingDown,
    }
}

/// The public fields of one issuer.
fn issuer(i: &OidcIssuer) -> AuthIssuer {
    AuthIssuer {
        name: i.name.clone(),
        issuer: i.issuer.clone(),
        client_id: i.client_id.clone(),
        scopes: i.scopes.clone(),
        default: i.default,
        bearer: match i.bearer {
            Bearer::IdToken => "id_token",
            Bearer::AccessToken => "access_token",
        }
        .to_owned(),
    }
}

impl SystemServiceApi {
    async fn runtime_info(s: &Services) -> GetRuntimeInfoResponse {
        let status = s.deps.runtime_status.status();
        let Ok(info) = s.deps.runtime.info().await else {
            return GetRuntimeInfoResponse {
                connected: false,
                global_policy_active: status.global_policy_active,
                last_contact_time: status.last_contact.map(ts),
                last_error: UNREACHABLE.to_owned(),
                ..GetRuntimeInfoResponse::default()
            };
        };
        // The runtime reports a name and version per extension; its kind and protocol are
        // not in `fort-core`'s `RuntimeInfo`.
        let extensions = info
            .extensions
            .into_iter()
            .map(|e| RuntimeExtension {
                kind: ExtensionKind::Unspecified.into(),
                configured_name: e.name.clone(),
                implementation_name: e.name,
                implementation_version: e.version,
                protocol_major: 0,
                protocol_minor: 0,
            })
            .collect();
        GetRuntimeInfoResponse {
            connected: true,
            governed: info.governed,
            missing_extensions: info.missing,
            runtime: info.runtime.to_owned(),
            gateway_version: info.version,
            compute_driver: info.compute_driver,
            extensions,
            global_policy_active: status.global_policy_active,
            last_contact_time: status.last_contact.map(ts),
            last_error: status.last_error.unwrap_or_default(),
        }
    }

    async fn stats(s: &Services) -> Result<GetStatsResponse, ApiError> {
        let c = counts(s).await?;
        // A ledger that cannot be read does not fail the call: since-boot is counted so far and
        // the 24-hour fields are absent (design/06 §2.3).
        let (decisions, window, (ledger_entries, ledger_streams)) = {
            let mut cursor = s.stats.lock().await;
            let decisions = cursor.advance(&*s.deps.ledger).await;
            let window = cursor.window(&*s.deps.ledger, s.clock.now()).await;
            let size = cursor.ledger_size(&*s.deps.ledger).await;
            (decisions, window, size)
        };
        // The effective global stop: a global stop covers every agent id, the nil id belongs to
        // no agent, and the switch answers `All` while its set is unavailable.
        let global_stop_active = matches!(
            s.deps.stops.is_stopped(AgentId::from_ulid(Ulid(0))),
            Some(StopScope::All)
        );
        // Read apart from the window: an unreadable writer never hides the loss count, and an
        // unscannable ledger never hides the writer's health.
        let ledger_writer = writer(s.deps.ledger_health.writer_health(), s.clock.now());
        Ok(GetStatsResponse {
            agents_by_state: c
                .agents_by_state
                .into_iter()
                .map(|(state, count)| StateCount {
                    state: state.to_owned(),
                    count,
                })
                .collect(),
            projects: c.projects,
            tool_servers: c.tool_servers,
            approvals_pending: c.approvals_pending,
            ledger_entries,
            ledger_streams,
            gate_decisions_since_boot: decisions,
            boot_time: Some(ts(s.deps.boot_time)),
            global_stop_active,
            approvals_decided_24h: window.map(|w| w.approvals_decided),
            approvals_expired_24h: window.map(|w| w.approvals_expired),
            decisions_24h: window.map(|w| DecisionCounts {
                allow: w.allow,
                ask: w.ask,
                deny: w.deny,
                fail: w.fail,
            }),
            loss_records_24h: window.map(|w| w.loss_records),
            ledger_writer,
        })
    }
}

#[tonic::async_trait]
impl SystemService for SystemServiceApi {
    async fn health(
        &self,
        _request: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("SystemService.Health");
        };
        let status = serving(*s.readiness.borrow());
        Ok(Response::new(HealthResponse {
            status: status.into(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            boot_id: s.boot().to_string(),
        }))
    }

    async fn get_auth_config(
        &self,
        _request: Request<GetAuthConfigRequest>,
    ) -> Result<Response<GetAuthConfigResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("SystemService.GetAuthConfig");
        };
        let issuers = s.config.auth.oidc.issuers.iter().map(issuer).collect();
        Ok(Response::new(GetAuthConfigResponse { issuers }))
    }

    async fn get_runtime_info(
        &self,
        _request: Request<GetRuntimeInfoRequest>,
    ) -> Result<Response<GetRuntimeInfoResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("SystemService.GetRuntimeInfo");
        };
        Ok(Response::new(Self::runtime_info(s).await))
    }

    async fn get_stats(
        &self,
        _request: Request<GetStatsRequest>,
    ) -> Result<Response<GetStatsResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("SystemService.GetStats");
        };
        Ok(Response::new(Self::stats(s).await?))
    }

    async fn run_probe(
        &self,
        request: Request<RunProbeRequest>,
    ) -> Result<Response<RunProbeResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("SystemService.RunProbe");
        };
        super::system_probe::run_probe(s, request).await
    }
}

//! The only daemon operations this crate can perform (design/09 §2.3). No method completes a
//! decision, releases a stop, applies policy, or changes providers, identities, roles or
//! tokens (OPM-001, OPM-003): `xtask` refuses any such call in this crate.

use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::BundleHash;
use fort_core::identity::Permission;
use fort_proto::v1::agent_service_client::AgentServiceClient;
use fort_proto::v1::approval_service_client::ApprovalServiceClient;
use fort_proto::v1::identity_service_client::IdentityServiceClient;
use fort_proto::v1::ledger_service_client::LedgerServiceClient;
use fort_proto::v1::policy_service_client::PolicyServiceClient;
use fort_proto::v1::system_service_client::SystemServiceClient;
use fort_proto::v1::{
    BeginDecisionRequest, BeginDecisionResponse, BundleFormat, BundleSource,
    CancelChallengeRequest, DiffBundleRequest, DiffBundleResponse, ErrorCode, ExplainAgentRequest,
    ExplainAgentResponse, GetAgentRequest, GetApprovalRequest, GetChallengeRequest,
    GetChallengeResponse, GetRuleRequest, GetRuleResponse, GetStatsRequest, GetStatsResponse,
    ListAgentsRequest, ListAgentsResponse, ListApprovalsRequest, ListApprovalsResponse,
    ListStreamsRequest, ListStreamsResponse, QueryLedgerRequest, QueryLedgerResponse,
    StopAgentRequest, StopAgentResponse, StopAllRequest, StopAllResponse, VerifyRangeRequest,
    WhoAmIRequest, WhoAmIResponse,
};
use prost::bytes::Bytes;
use tonic::metadata::{Ascii, MetadataValue};
use tonic::transport::Channel;
use tonic::{Code, Request, Response, Status};
use zeroize::Zeroizing;

use crate::McpError;
use crate::auth::{Auth, Bearer};
use crate::errors;
use crate::tls::PinnedChannel;

pub use fort_proto::v1::{Agent, Approval, VerifyReport};

/// `IdentityService.WhoAmI`'s answer.
pub type WhoAmI = WhoAmIResponse;
/// `AgentService.StopAgent`'s answer.
pub type StopResult = StopAgentResponse;
/// `ApprovalService.BeginDecision`'s answer: the step-up to show a human (not core's row).
pub type StepUpChallenge = BeginDecisionResponse;
/// `ApprovalService.GetChallenge`'s answer.
pub type ChallengeStatus = GetChallengeResponse;
/// `PolicyService.GetRule`'s answer.
pub type RuleInfo = GetRuleResponse;
/// `PolicyService.DiffBundle`'s answer.
pub type DiffResponse = DiffBundleResponse;
/// `SystemService.GetStats`'s answer.
pub type Stats = GetStatsResponse;

/// What `policy_diff` compares a bundle with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffBase {
    /// The active bundle.
    Active,
    /// The active bundle, which must have this hash (else `bundle_conflict`).
    Expected(BundleHash),
}

/// Which hint a `not_authenticated` error carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthHint {
    /// No usable cached credential, or the session ended: `fort login`.
    Login,
    /// The identity provider could not be reached during a refresh.
    IdpUnavailable,
    /// `FORT_TOKEN_FILE` is unusable (mode, owner, symlink, relative, not `arc_pat_`).
    TokenFile,
}

/// A daemon answer other than OK. Only codes and catalogue values are kept: `reason` is
/// compared with fixed strings and never shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcFailure {
    /// The gRPC code.
    pub code: Code,
    /// `ErrorDetail.code`, when one came.
    pub detail: Option<ErrorCode>,
    /// `ErrorDetail.reason`.
    pub reason: String,
    /// The first `missing_permissions[].permission` that is in the catalogue.
    pub required_permission: Option<Permission>,
    /// `ErrorDetail.retryable`.
    pub retryable: bool,
}

/// A daemon call failed; the tool maps it to an MCP tool error (design/09 §3.6).
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// No usable credential, or refresh failed.
    #[error("not authenticated")]
    NotAuthenticated {
        /// What the user should do.
        hint: AuthHint,
    },
    /// The daemon's CA differs from the pinned one (hint: `fort login --reset-trust`).
    #[error("trust mismatch")]
    TrustMismatch,
    /// The daemon could not be reached, or did not answer in time.
    #[error("daemon unavailable")]
    Unavailable,
    /// The daemon's answer lacked a required field.
    #[error("malformed answer: missing {what}")]
    Malformed {
        /// The field.
        what: &'static str,
    },
    /// The daemon refused or failed the call.
    #[error("rpc failed: {:?}", .0.code)]
    Rpc(RpcFailure),
}

/// The daemon operations of the operator tools, over the generated `fort-proto` client.
#[async_trait]
pub trait DaemonClient: Send + Sync {
    /// `IdentityService.WhoAmI`.
    async fn who_am_i(&self) -> Result<WhoAmI, ClientError>;
    /// `AgentService.ListAgents`.
    async fn list_agents(&self, r: ListAgentsRequest) -> Result<ListAgentsResponse, ClientError>;
    /// `AgentService.GetAgent`.
    async fn get_agent(&self, r: GetAgentRequest) -> Result<Agent, ClientError>;
    /// `AgentService.StopAgent`.
    async fn stop_agent(&self, r: StopAgentRequest) -> Result<StopResult, ClientError>;
    /// `AgentService.StopAll`.
    async fn stop_all(&self, r: StopAllRequest) -> Result<StopAllResponse, ClientError>;
    /// `ApprovalService.ListApprovals`.
    async fn list_approvals(
        &self,
        r: ListApprovalsRequest,
    ) -> Result<ListApprovalsResponse, ClientError>;
    /// `ApprovalService.GetApproval`.
    async fn get_approval(&self, r: GetApprovalRequest) -> Result<Approval, ClientError>;
    /// `ApprovalService.BeginDecision`: starts a human step-up; never decides.
    async fn begin_decision(&self, r: BeginDecisionRequest)
    -> Result<StepUpChallenge, ClientError>;
    /// `ApprovalService.GetChallenge`: observe only (R7).
    async fn get_challenge(&self, r: GetChallengeRequest) -> Result<ChallengeStatus, ClientError>;
    /// `ApprovalService.CancelChallenge` (R7).
    async fn cancel_challenge(&self, r: CancelChallengeRequest) -> Result<(), ClientError>;
    /// `LedgerService.QueryLedger`.
    async fn query_ledger(&self, r: QueryLedgerRequest)
    -> Result<QueryLedgerResponse, ClientError>;
    /// `LedgerService.VerifyRange`.
    async fn verify_range(&self, r: VerifyRangeRequest) -> Result<VerifyReport, ClientError>;
    /// `PolicyService.GetRule` (R7).
    async fn get_rule(&self, r: GetRuleRequest) -> Result<RuleInfo, ClientError>;
    /// `PolicyService.DiffBundle` of a packed bundle against `against`.
    async fn policy_diff(
        &self,
        bundle_tar: Bytes,
        against: DiffBase,
    ) -> Result<DiffResponse, ClientError>;
    /// `LedgerService.ListStreams`.
    async fn list_streams(&self, r: ListStreamsRequest)
    -> Result<ListStreamsResponse, ClientError>;
    /// `SystemService.GetStats`.
    async fn stats(&self) -> Result<Stats, ClientError>;
    /// `PolicyService.ExplainAgent` (tool 14, M16a).
    async fn explain_agent(
        &self,
        r: ExplainAgentRequest,
    ) -> Result<ExplainAgentResponse, ClientError>;
}

/// `x-fort-client`.
const CLIENT: &str = concat!("fort-mcp/", env!("CARGO_PKG_VERSION"));

/// `x-fort-mcp-client`, set once from `initialize`.
#[derive(Debug, Default)]
pub(crate) struct ClientInfoSlot(OnceLock<MetadataValue<Ascii>>);

impl ClientInfoSlot {
    pub(crate) fn set(&self, sanitized: &str) {
        if let Ok(v) = MetadataValue::try_from(sanitized) {
            let _ = self.0.set(v);
        }
    }
}

/// [`DaemonClient`] over one pinned TLS channel, with the operator's own bearer on every call.
pub(crate) struct TonicDaemonClient {
    auth: Arc<Auth>,
    channel: PinnedChannel,
    client_info: Arc<ClientInfoSlot>,
    timeout: Duration,
}

impl std::fmt::Debug for TonicDaemonClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TonicDaemonClient")
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl TonicDaemonClient {
    pub(crate) fn new(
        server: &str,
        timeout: Duration,
        auth: Arc<Auth>,
        client_info: Arc<ClientInfoSlot>,
    ) -> Result<Self, McpError> {
        let channel =
            PinnedChannel::new(server, timeout, auth.context_name().into(), auth.trust())?;
        Ok(Self {
            auth,
            channel,
            client_info,
            timeout,
        })
    }

    /// One RPC: refreshed once more and retried once on `TOKEN_EXPIRED` (authn refuses before
    /// any handler runs, so the first attempt did nothing).
    async fn call<Req, Resp, F, Fut>(&self, req: Req, f: F) -> Result<Resp, ClientError>
    where
        Req: Clone,
        F: Fn(Channel, Request<Req>) -> Fut,
        Fut: Future<Output = Result<Response<Resp>, Status>>,
    {
        let mut bearer = self.auth.bearer().await?;
        let mut retried = false;
        loop {
            let channel = self.channel.get().await?;
            // `Endpoint::timeout` ends at the response headers; the body and trailers count too.
            let call = f(channel, self.request(req.clone(), &bearer)?);
            let Ok(answer) = tokio::time::timeout(self.timeout, call).await else {
                return Err(ClientError::Unavailable);
            };
            match answer {
                Ok(r) => return Ok(r.into_inner()),
                Err(s) if !retried && errors::is_token_expired(&s) => {
                    bearer = self.auth.after_token_expired(&bearer).await?;
                    retried = true;
                }
                Err(s) if errors::is_timeout(&s) => return Err(ClientError::Unavailable),
                Err(s) if errors::is_transport(&s) => return Err(self.channel.classify().await),
                Err(s) => return Err(errors::decode_status(&s)),
            }
        }
    }

    fn request<T>(&self, msg: T, bearer: &Bearer) -> Result<Request<T>, ClientError> {
        let header = Zeroizing::new(format!("Bearer {}", bearer.value.as_str()));
        let mut auth = MetadataValue::try_from(header.as_str()).map_err(|_| {
            ClientError::NotAuthenticated {
                hint: crate::client::AuthHint::Login,
            }
        })?;
        auth.set_sensitive(true);
        let mut r = Request::new(msg);
        let md = r.metadata_mut();
        md.insert("authorization", auth);
        md.insert("x-fort-client", MetadataValue::from_static(CLIENT));
        if let Some(v) = self.client_info.0.get() {
            md.insert("x-fort-mcp-client", v.clone());
        }
        Ok(r)
    }
}

macro_rules! rpc {
    ($self:ident, $client:ident, $method:ident, $req:expr) => {
        $self
            .call($req, |c, r| async move { $client::new(c).$method(r).await })
            .await
    };
}

#[async_trait]
impl DaemonClient for TonicDaemonClient {
    async fn who_am_i(&self) -> Result<WhoAmI, ClientError> {
        rpc!(self, IdentityServiceClient, who_am_i, WhoAmIRequest {})
    }
    async fn list_agents(&self, r: ListAgentsRequest) -> Result<ListAgentsResponse, ClientError> {
        rpc!(self, AgentServiceClient, list_agents, r)
    }
    async fn get_agent(&self, r: GetAgentRequest) -> Result<Agent, ClientError> {
        rpc!(self, AgentServiceClient, get_agent, r)?
            .agent
            .ok_or(ClientError::Malformed { what: "agent" })
    }
    async fn stop_agent(&self, r: StopAgentRequest) -> Result<StopResult, ClientError> {
        rpc!(self, AgentServiceClient, stop_agent, r)
    }
    async fn stop_all(&self, r: StopAllRequest) -> Result<StopAllResponse, ClientError> {
        rpc!(self, AgentServiceClient, stop_all, r)
    }
    async fn list_approvals(
        &self,
        r: ListApprovalsRequest,
    ) -> Result<ListApprovalsResponse, ClientError> {
        rpc!(self, ApprovalServiceClient, list_approvals, r)
    }
    async fn get_approval(&self, r: GetApprovalRequest) -> Result<Approval, ClientError> {
        rpc!(self, ApprovalServiceClient, get_approval, r)?
            .approval
            .ok_or(ClientError::Malformed { what: "approval" })
    }
    async fn begin_decision(
        &self,
        r: BeginDecisionRequest,
    ) -> Result<StepUpChallenge, ClientError> {
        rpc!(self, ApprovalServiceClient, begin_decision, r)
    }
    async fn get_challenge(&self, r: GetChallengeRequest) -> Result<ChallengeStatus, ClientError> {
        rpc!(self, ApprovalServiceClient, get_challenge, r)
    }
    async fn cancel_challenge(&self, r: CancelChallengeRequest) -> Result<(), ClientError> {
        rpc!(self, ApprovalServiceClient, cancel_challenge, r).map(|_| ())
    }
    async fn query_ledger(
        &self,
        r: QueryLedgerRequest,
    ) -> Result<QueryLedgerResponse, ClientError> {
        rpc!(self, LedgerServiceClient, query_ledger, r)
    }
    async fn verify_range(&self, r: VerifyRangeRequest) -> Result<VerifyReport, ClientError> {
        rpc!(self, LedgerServiceClient, verify_range, r)?
            .report
            .ok_or(ClientError::Malformed { what: "report" })
    }
    async fn get_rule(&self, r: GetRuleRequest) -> Result<RuleInfo, ClientError> {
        rpc!(self, PolicyServiceClient, get_rule, r)
    }
    async fn policy_diff(
        &self,
        bundle_tar: Bytes,
        against: DiffBase,
    ) -> Result<DiffResponse, ClientError> {
        let req = DiffBundleRequest {
            project: String::new(),
            bundle: Some(BundleSource {
                format: BundleFormat::Tar.into(),
                archive: bundle_tar.to_vec(),
            }),
        };
        let resp = rpc!(self, PolicyServiceClient, diff_bundle, req)?;
        // The request has no expected-hash field: the check is the client's (fail closed).
        if let DiffBase::Expected(h) = against {
            let active = resp.active_bundle_hash.as_str();
            if active != h.to_string() && active != h.prefixed() {
                return Err(ClientError::Rpc(RpcFailure {
                    code: Code::Aborted,
                    detail: Some(ErrorCode::BundleConflict),
                    reason: String::new(),
                    required_permission: None,
                    retryable: false,
                }));
            }
        }
        Ok(resp)
    }
    async fn list_streams(
        &self,
        r: ListStreamsRequest,
    ) -> Result<ListStreamsResponse, ClientError> {
        rpc!(self, LedgerServiceClient, list_streams, r)
    }
    async fn stats(&self) -> Result<Stats, ClientError> {
        rpc!(self, SystemServiceClient, get_stats, GetStatsRequest {})
    }
    async fn explain_agent(
        &self,
        r: ExplainAgentRequest,
    ) -> Result<ExplainAgentResponse, ClientError> {
        rpc!(self, PolicyServiceClient, explain_agent, r)
    }
}

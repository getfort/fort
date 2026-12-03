//! Fake Approval, Ledger, Provider and Identity services (M13c), scripted like `control`: each
//! records its requests (`Ctl::seen`, `Ctl::fail`) and answers from [`Adm`].

use fort_proto::v1::approval_service_server::ApprovalService;
use fort_proto::v1::identity_service_server::IdentityService;
use fort_proto::v1::ledger_service_server::LedgerService;
use fort_proto::v1::provider_service_server::ProviderService;
use fort_proto::v1::*;
use tonic::codegen::BoxStream;
use tonic::codegen::tokio_stream;
use tonic::{Request, Response, Status, Streaming};

use super::FakeApi;
use super::control::ok;

/// The script and what the fake saw.
#[derive(Default)]
pub struct Adm {
    /// `ListApprovals` and `GetApproval` answer from these.
    pub approvals: Vec<Approval>,
    /// `WatchApprovals` sends these, then ends.
    pub approval_watch: Vec<WatchApprovalsResponse>,
    /// `BeginDecision`'s answer.
    pub begin: BeginDecisionResponse,
    /// `GetChallenge` answers in order; the last one repeats.
    pub challenges: Vec<GetChallengeResponse>,
    /// `QueryLedger` and `VerifyRange` answers.
    pub entries: Vec<LedgerEntry>,
    pub verify: VerifyReport,
    /// `ExportLedger` streams these bytes in 64 KiB chunks.
    pub export: Vec<u8>,
    /// Providers `ListProviders` and `GetProvider` answer from.
    pub providers: Vec<Provider>,
    /// `RotateProvider`'s answer.
    pub rotate: RotateProviderResponse,
    /// The messages of each `RegisterProvider` and `RotateProvider` stream.
    pub registers: Vec<Vec<RegisterProviderRequest>>,
    pub rotates: Vec<Vec<RotateProviderRequest>>,
    /// Principals `ListPrincipals` lists.
    pub principals: Vec<Principal>,
    /// `IssueToken`'s token.
    pub token: String,
    /// Requests seen, typed.
    pub begins: Vec<BeginDecisionRequest>,
    pub lists: Vec<ListApprovalsRequest>,
    pub queries: Vec<QueryLedgerRequest>,
    pub exports: Vec<ExportLedgerRequest>,
    pub issues: Vec<IssueTokenRequest>,
    pub puts: Vec<PutRoleRequest>,
    pub binds: Vec<BindRoleRequest>,
}

impl FakeApi {
    fn adm<R>(&self, f: impl FnOnce(&mut Adm) -> R) -> R {
        f(&mut self.0.lock().unwrap().adm)
    }
}

fn stream<T: Send + 'static>(items: Vec<T>) -> BoxStream<T> {
    Box::pin(tokio_stream::iter(items.into_iter().map(Ok)))
}

#[tonic::async_trait]
impl ApprovalService for FakeApi {
    type WatchApprovalsStream = BoxStream<WatchApprovalsResponse>;

    async fn list_approvals(
        &self,
        r: Request<ListApprovalsRequest>,
    ) -> Result<Response<ListApprovalsResponse>, Status> {
        self.ctl("ListApprovals", &r)?;
        let approvals = self.adm(|a| {
            a.lists.push(r.get_ref().clone());
            a.approvals.clone()
        });
        ok(ListApprovalsResponse {
            approvals,
            next_page_token: String::new(),
        })
    }
    async fn get_approval(
        &self,
        r: Request<GetApprovalRequest>,
    ) -> Result<Response<GetApprovalResponse>, Status> {
        self.ctl("GetApproval", &r)?;
        let req = r.into_inner();
        let found = self.adm(|a| {
            a.approvals
                .iter()
                .find(|x| x.id == req.approval_id)
                .cloned()
        });
        let mut approval = found.ok_or_else(|| Status::not_found("no approval"))?;
        if !req.raw {
            approval.canonical_jcs.clear();
        }
        ok(GetApprovalResponse {
            approval: Some(approval),
        })
    }
    async fn watch_approvals(
        &self,
        r: Request<WatchApprovalsRequest>,
    ) -> Result<Response<Self::WatchApprovalsStream>, Status> {
        self.ctl("WatchApprovals", &r)?;
        ok(stream(self.adm(|a| a.approval_watch.clone())))
    }
    async fn begin_decision(
        &self,
        r: Request<BeginDecisionRequest>,
    ) -> Result<Response<BeginDecisionResponse>, Status> {
        self.ctl("BeginDecision", &r)?;
        ok(self.adm(|a| {
            a.begins.push(r.get_ref().clone());
            a.begin.clone()
        }))
    }
    async fn get_challenge(
        &self,
        r: Request<GetChallengeRequest>,
    ) -> Result<Response<GetChallengeResponse>, Status> {
        self.ctl("GetChallenge", &r)?;
        let next = self.adm(|a| {
            if a.challenges.len() > 1 {
                a.challenges.remove(0)
            } else {
                a.challenges.first().cloned().unwrap_or_default()
            }
        });
        ok(next)
    }
    async fn cancel_challenge(
        &self,
        r: Request<CancelChallengeRequest>,
    ) -> Result<Response<CancelChallengeResponse>, Status> {
        self.ctl("CancelChallenge", &r)?;
        ok(CancelChallengeResponse {
            state: ChallengeState::Cancelled.into(),
        })
    }
}

#[tonic::async_trait]
impl LedgerService for FakeApi {
    type ExportLedgerStream = BoxStream<ExportLedgerResponse>;

    async fn query_ledger(
        &self,
        r: Request<QueryLedgerRequest>,
    ) -> Result<Response<QueryLedgerResponse>, Status> {
        self.ctl("QueryLedger", &r)?;
        let entries = self.adm(|a| {
            a.queries.push(r.get_ref().clone());
            a.entries.clone()
        });
        ok(QueryLedgerResponse {
            entries,
            next_page_token: String::new(),
        })
    }
    async fn list_streams(
        &self,
        r: Request<ListStreamsRequest>,
    ) -> Result<Response<ListStreamsResponse>, Status> {
        self.ctl("ListStreams", &r)?;
        ok(ListStreamsResponse::default())
    }
    async fn get_checkpoint(
        &self,
        r: Request<GetCheckpointRequest>,
    ) -> Result<Response<GetCheckpointResponse>, Status> {
        self.ctl("GetCheckpoint", &r)?;
        ok(GetCheckpointResponse::default())
    }
    async fn verify_range(
        &self,
        r: Request<VerifyRangeRequest>,
    ) -> Result<Response<VerifyRangeResponse>, Status> {
        self.ctl("VerifyRange", &r)?;
        ok(VerifyRangeResponse {
            report: Some(self.adm(|a| a.verify.clone())),
        })
    }
    async fn accept_heads(
        &self,
        r: Request<AcceptHeadsRequest>,
    ) -> Result<Response<AcceptHeadsResponse>, Status> {
        self.ctl("AcceptHeads", &r)?;
        ok(AcceptHeadsResponse::default())
    }
    async fn export_ledger(
        &self,
        r: Request<ExportLedgerRequest>,
    ) -> Result<Response<Self::ExportLedgerStream>, Status> {
        self.ctl("ExportLedger", &r)?;
        let data = self.adm(|a| {
            a.exports.push(r.get_ref().clone());
            a.export.clone()
        });
        let chunks = data
            .chunks(64 * 1024)
            .map(|c| ExportLedgerResponse { data: c.to_vec() })
            .collect();
        ok(stream(chunks))
    }
}

/// The header of a provider stream, and every message.
async fn collect<T>(r: Request<Streaming<T>>) -> Result<Vec<T>, Status> {
    let mut s = r.into_inner();
    let mut all = Vec::new();
    while let Some(m) = s.message().await? {
        all.push(m);
    }
    Ok(all)
}

#[tonic::async_trait]
impl ProviderService for FakeApi {
    async fn list_providers(
        &self,
        r: Request<ListProvidersRequest>,
    ) -> Result<Response<ListProvidersResponse>, Status> {
        self.ctl("ListProviders", &r)?;
        ok(ListProvidersResponse {
            providers: self.adm(|a| a.providers.clone()),
            next_page_token: String::new(),
        })
    }
    async fn get_provider(
        &self,
        r: Request<GetProviderRequest>,
    ) -> Result<Response<GetProviderResponse>, Status> {
        self.ctl("GetProvider", &r)?;
        let name = r.into_inner().name;
        let found = self.adm(|a| a.providers.iter().find(|p| p.name == name).cloned());
        ok(GetProviderResponse {
            provider: Some(found.ok_or_else(|| Status::not_found("no provider"))?),
        })
    }
    async fn register_provider(
        &self,
        r: Request<Streaming<RegisterProviderRequest>>,
    ) -> Result<Response<RegisterProviderResponse>, Status> {
        self.record("RegisterProvider", &r);
        let all = collect(r).await?;
        let Some(register_provider_request::Msg::Header(h)) =
            all.first().and_then(|m| m.msg.clone())
        else {
            return Err(Status::invalid_argument("no header"));
        };
        self.adm(|a| a.registers.push(all));
        ok(RegisterProviderResponse {
            provider: Some(Provider {
                name: h.name,
                kind: h.kind,
                mode: h.mode,
                status: "ready".into(),
                ..Provider::default()
            }),
        })
    }
    async fn rotate_provider(
        &self,
        r: Request<Streaming<RotateProviderRequest>>,
    ) -> Result<Response<RotateProviderResponse>, Status> {
        self.record("RotateProvider", &r);
        let all = collect(r).await?;
        ok(self.adm(|a| {
            a.rotates.push(all);
            a.rotate.clone()
        }))
    }
    async fn delete_provider(
        &self,
        r: Request<DeleteProviderRequest>,
    ) -> Result<Response<DeleteProviderResponse>, Status> {
        self.ctl("DeleteProvider", &r)?;
        ok(DeleteProviderResponse {})
    }
}

/// `IdentityService`: the scripted handlers as written, and the rest recorded through
/// `ctl` with a default answer. The macro writes the whole impl, so `async_trait` sees every
/// method.
macro_rules! identity_fake {
    ({ $($scripted:item)* } $($name:ident($req:ident) -> $resp:ident = $rpc:literal;)*) => {
        #[tonic::async_trait]
        impl IdentityService for FakeApi {
            $($scripted)*
            $(async fn $name(&self, r: Request<$req>) -> Result<Response<$resp>, Status> {
                self.ctl($rpc, &r)?;
                ok($resp::default())
            })*
        }
    };
}

identity_fake! {
    {
    async fn who_am_i(
        &self,
        r: Request<WhoAmIRequest>,
    ) -> Result<Response<WhoAmIResponse>, Status> {
        let delay = self.0.lock().unwrap().whoami_delay;
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        self.who_am_i_scripted(&r)
    }
    async fn list_principals(
        &self,
        r: Request<ListPrincipalsRequest>,
    ) -> Result<Response<ListPrincipalsResponse>, Status> {
        self.ctl("ListPrincipals", &r)?;
        ok(ListPrincipalsResponse {
            principals: self.adm(|a| a.principals.clone()),
            next_page_token: String::new(),
        })
    }
    async fn issue_token(
        &self,
        r: Request<IssueTokenRequest>,
    ) -> Result<Response<IssueTokenResponse>, Status> {
        self.ctl("IssueToken", &r)?;
        ok(self.adm(|a| {
            a.issues.push(r.get_ref().clone());
            IssueTokenResponse {
                info: Some(TokenInfo {
                    id: "01JB8Z5Q3W4X6Y7Z8A9BTOKEN0".into(),
                    ..TokenInfo::default()
                }),
                token: a.token.clone(),
            }
        }))
    }
    async fn link_slack_user(
        &self,
        r: Request<LinkSlackUserRequest>,
    ) -> Result<Response<LinkSlackUserResponse>, Status> {
        self.ctl("LinkSlackUser", &r)?;
        ok(LinkSlackUserResponse {
            code: "ABCD2345".into(),
            instructions: "send `link ABCD2345` to the Fort app in Slack".into(),
            ..LinkSlackUserResponse::default()
        })
    }
    async fn put_role(
        &self,
        r: Request<PutRoleRequest>,
    ) -> Result<Response<PutRoleResponse>, Status> {
        self.ctl("PutRole", &r)?;
        let role = r.get_ref().role.clone();
        self.adm(|a| a.puts.push(r.into_inner()));
        ok(PutRoleResponse { role })
    }
    async fn bind_role(
        &self,
        r: Request<BindRoleRequest>,
    ) -> Result<Response<BindRoleResponse>, Status> {
        self.ctl("BindRole", &r)?;
        let binding = r.get_ref().binding.clone();
        self.adm(|a| a.binds.push(r.into_inner()));
        ok(BindRoleResponse { binding })
    }
    }
    list_roles(ListRolesRequest) -> ListRolesResponse = "ListRoles";
    list_role_bindings(ListRoleBindingsRequest) -> ListRoleBindingsResponse = "ListRoleBindings";
    list_tokens(ListTokensRequest) -> ListTokensResponse = "ListTokens";
    create_service_account(CreateServiceAccountRequest) -> CreateServiceAccountResponse = "CreateServiceAccount";
    delete_service_account(DeleteServiceAccountRequest) -> DeleteServiceAccountResponse = "DeleteServiceAccount";
    revoke_token(RevokeTokenRequest) -> RevokeTokenResponse = "RevokeToken";
    disable_principal(DisablePrincipalRequest) -> DisablePrincipalResponse = "DisablePrincipal";
    enable_principal(EnablePrincipalRequest) -> EnablePrincipalResponse = "EnablePrincipal";
    unlink_slack_user(UnlinkSlackUserRequest) -> UnlinkSlackUserResponse = "UnlinkSlackUser";
    delete_role(DeleteRoleRequest) -> DeleteRoleResponse = "DeleteRole";
    unbind_role(UnbindRoleRequest) -> UnbindRoleResponse = "UnbindRole";
}

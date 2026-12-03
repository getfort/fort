//! `World`'s calls through `router()` (a bearer or break-glass), a reader for their
//! responses, and what a test reads back: challenge rows, approval states and the evidence the
//! store's units of work wrote.

use std::marker::PhantomData;
use std::pin::Pin;
use std::time::Duration;

use fort_core::ApprovalId;
use fort_core::approval::{Approval, ApprovalState, ChallengeId, ChallengeState, StepUpChallenge};
use fort_core::ledger::payload::EntryBody;
use fort_proto::v1 as pb;
use fort_store::repos::{ApprovalRepo, LedgerOutboxRepo, StepUpRepo};
use hyper::body::Body as _;
use prost::Message;
use tonic::body::Body;
use tonic::transport::server::TcpConnectInfo;
use tonic::{Code, Status};
use tower::ServiceExt as _;

use super::support::{Who, World};
use crate::authz::layer_tests::grpc;
use crate::router;

const SVC: &str = "/fort.v1.ApprovalService/";

impl World {
    /// One unary call.
    pub(crate) async fn call<M: Message + Default>(
        &self,
        who: Who,
        rpc: &str,
        req: &impl Message,
    ) -> Result<M, Status> {
        let mut feed = self.stream(who, rpc, req).await?;
        feed.next().await.expect("a response")
    }

    /// The HTTP request of one call.
    pub(crate) fn request(
        who: Who,
        rpc: &str,
        req: &impl Message,
    ) -> tonic::codegen::http::Request<tonic::body::Body> {
        let path = format!("{SVC}{rpc}");
        let Who::User(n) = who else {
            let mut http = grpc(&path, req, None);
            http.extensions_mut().remove::<TcpConnectInfo>();
            http.extensions_mut()
                .insert(fort_authn::peercred::AdmittedPeer {
                    cred: fort_authn::peercred::PeerCred {
                        uid: 0,
                        gid: 0,
                        pid: 1,
                    },
                    groups: Vec::new(),
                });
            return http;
        };
        grpc(&path, req, Some(&format!("Bearer {n}")))
    }

    /// One unary call by a signed-in local person, through the console's router (M25c).
    pub(crate) async fn call_local<M: Message + Default>(
        &self,
        who: std::sync::Arc<fort_authn::local::VerifiedLocalCaller>,
        rpc: &str,
        req: &impl Message,
    ) -> Result<M, Status> {
        let mut http = grpc(&format!("{SVC}{rpc}"), req, None);
        http.extensions_mut().insert(who);
        let resp = crate::console_router(&self.deps)
            .oneshot(http)
            .await
            .unwrap();
        if let Some(st) = Status::from_header_map(resp.headers()).filter(|s| s.code() != Code::Ok) {
            return Err(st);
        }
        let mut feed = Feed {
            body: resp.into_body(),
            buf: Vec::new(),
            ended: false,
            _m: PhantomData,
        };
        feed.next().await.expect("a response")
    }

    /// A server-streaming call, or the status it was refused with.
    pub(crate) async fn stream<M: Message + Default>(
        &self,
        who: Who,
        rpc: &str,
        req: &impl Message,
    ) -> Result<Feed<M>, Status> {
        let http = Self::request(who, rpc, req);
        let resp = router(&self.deps).oneshot(http).await.unwrap();
        if let Some(st) = Status::from_header_map(resp.headers()).filter(|s| s.code() != Code::Ok) {
            return Err(st);
        }
        Ok(Feed {
            body: resp.into_body(),
            buf: Vec::new(),
            ended: false,
            _m: PhantomData,
        })
    }

    /// The request of a `BeginDecision` to approve `id` once.
    pub(crate) fn begin_request(id: ApprovalId) -> pb::BeginDecisionRequest {
        pb::BeginDecisionRequest {
            approval_id: id.to_string(),
            decision: pb::Decision::Approve.into(),
            grant_scope: pb::GrantScope::Once.into(),
            comment: String::new(),
        }
    }

    /// `who` begins approving `id` once.
    pub(crate) async fn begin(
        &self,
        who: Who,
        id: ApprovalId,
    ) -> Result<pb::BeginDecisionResponse, Status> {
        self.call(who, "BeginDecision", &Self::begin_request(id))
            .await
    }

    /// User `n` begins approving `id` once; the challenge `begin` started.
    pub(crate) async fn begin_once(&self, n: u8, id: ApprovalId) -> StepUpChallenge {
        let resp = self.begin(Who::User(n), id).await.unwrap();
        let c = self.idp.last();
        assert_eq!(resp.challenge_id, c.id.to_string());
        c
    }

    pub(crate) async fn challenge(
        &self,
        who: Who,
        id: ChallengeId,
        wait: Option<Duration>,
    ) -> Result<pb::GetChallengeResponse, Status> {
        let req = pb::GetChallengeRequest {
            challenge_id: id.to_string(),
            wait: wait.map(|w| prost_types::Duration::try_from(w).unwrap()),
        };
        self.call(who, "GetChallenge", &req).await
    }

    /// The challenge's API state and failure, read by its challenger `n`.
    pub(crate) async fn shown(&self, n: u8, id: ChallengeId) -> (pb::ChallengeState, String) {
        let r = self.challenge(Who::User(n), id, None).await.unwrap();
        (r.state(), r.failure)
    }

    pub(crate) async fn cancel(
        &self,
        who: Who,
        id: ChallengeId,
    ) -> Result<pb::CancelChallengeResponse, Status> {
        let req = pb::CancelChallengeRequest {
            challenge_id: id.to_string(),
        };
        self.call(who, "CancelChallenge", &req).await
    }

    pub(crate) async fn get(&self, n: u8, id: ApprovalId, raw: bool) -> pb::Approval {
        let req = pb::GetApprovalRequest {
            approval_id: id.to_string(),
            raw,
        };
        let r: pb::GetApprovalResponse =
            self.call(Who::User(n), "GetApproval", &req).await.unwrap();
        r.approval.unwrap()
    }

    pub(crate) async fn watch(
        &self,
        n: u8,
        resume: &str,
    ) -> Result<Feed<pb::WatchApprovalsResponse>, Status> {
        let req = pb::WatchApprovalsRequest {
            project: String::new(),
            resume_token: resume.to_owned(),
        };
        self.stream(Who::User(n), "WatchApprovals", &req).await
    }

    /// The challenge row.
    pub(crate) async fn row(&self, id: ChallengeId) -> Option<StepUpChallenge> {
        StepUpRepo::get(&*self.store, id).await.unwrap()
    }

    /// The approval row.
    pub(crate) async fn approval(&self, id: ApprovalId) -> Approval {
        ApprovalRepo::get(&*self.store, id)
            .await
            .unwrap()
            .unwrap()
            .0
    }

    pub(crate) async fn state_of(&self, id: ApprovalId) -> ApprovalState {
        self.approval(id).await.state
    }

    /// Every entry the store's units of work wrote.
    pub(crate) async fn entries(&self) -> Vec<EntryBody> {
        let items = LedgerOutboxRepo::pending(&*self.store, 100_000)
            .await
            .unwrap();
        items.into_iter().map(|i| i.draft.body().clone()).collect()
    }

    /// `id`'s step-up evidence, in order: `started`, or the `step_up_failed` cause.
    pub(crate) async fn evidence(&self, id: ChallengeId) -> Vec<String> {
        self.entries()
            .await
            .into_iter()
            .filter_map(|e| match e {
                EntryBody::StepUpStarted(s) if s.challenge_id == id => Some("started".to_owned()),
                EntryBody::StepUpFailed(f) if f.challenge_id == id => {
                    serde_json::from_value(serde_json::to_value(f.cause).unwrap()).unwrap()
                }
                _ => None,
            })
            .collect()
    }

    /// `approval_decided` entries of approval `id`.
    pub(crate) async fn decided(&self, id: ApprovalId) -> usize {
        let all = self.entries().await;
        all.iter()
            .filter(|e| matches!(e, EntryBody::ApprovalDecided(d) if d.approval_id == id))
            .count()
    }

    /// Whether `id`'s poller still runs.
    pub(crate) fn polling(&self, id: ChallengeId) -> bool {
        self.api.inner.pollers.watch(id).is_some()
    }

    /// Lets tasks run until `id`'s challenge is no longer waiting in the store.
    pub(crate) async fn ended(&self, id: ChallengeId) -> StepUpChallenge {
        for _ in 0..10_000 {
            if let Some(c) = self.row(id).await
                && c.state != ChallengeState::Waiting
            {
                return c;
            }
            tokio::task::yield_now().await;
        }
        panic!("challenge {id} still waiting");
    }
}

/// A server stream read one message at a time.
pub(crate) struct Feed<M = pb::WatchApprovalsResponse> {
    body: Body,
    buf: Vec<u8>,
    ended: bool,
    _m: PhantomData<M>,
}

impl<M: prost::Message + Default> Feed<M> {
    /// The next message; `Err` with the stream's final status, or `None` once it ended OK.
    pub(crate) async fn next(&mut self) -> Option<Result<M, Status>> {
        loop {
            if let Some((head, tail)) = self.buf.split_at_checked(5) {
                let len = u32::from_be_bytes(head[1..5].try_into().unwrap()) as usize;
                if tail.len() >= len {
                    let msg = M::decode(&tail[..len]).unwrap();
                    self.buf.drain(..5 + len);
                    return Some(Ok(msg));
                }
            }
            if self.ended {
                return None;
            }
            let frame = std::future::poll_fn(|cx| Pin::new(&mut self.body).poll_frame(cx)).await;
            match frame {
                Some(Ok(f)) => match f.into_trailers() {
                    Ok(t) => {
                        self.ended = true;
                        let st = Status::from_header_map(&t).unwrap();
                        if st.code() != Code::Ok {
                            return Some(Err(st));
                        }
                    }
                    Err(f) => self.buf.extend_from_slice(&f.into_data().unwrap()),
                },
                Some(Err(e)) => panic!("stream body failed: {e}"),
                None => self.ended = true,
            }
        }
    }
}

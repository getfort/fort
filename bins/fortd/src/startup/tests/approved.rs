//! A widening apply through fortd as a person would do it (O1, API-013): a human signs in at
//! the fake IdP and pre-approves the bundle, then fortd's own group (break-glass, over the admin
//! socket) applies it. Nothing here writes a proof into the store or skips a check; the daemon's
//! poller completes the challenge from the IdP's answer.

use std::time::Duration;

use fort_proto::v1::policy_service_client::PolicyServiceClient;
use fort_proto::v1::{
    ApplyBundleResponse, ApplyStepUpPurpose, BeginApplyStepUpRequest, BundleFormat, BundleSource,
    ChallengeState, GetApplyStepUpRequest,
};
use fort_testkit::idp::FakeIdp;
use tonic::transport::Channel;
use tonic::{Code, Request};

use super::api;
use super::oidc::{accepted, now_s};
use super::support::Install;
use crate::startup::Running;

/// The person who pre-approves: `sub` `approver`, holding `admin` at global scope.
pub(crate) struct Human<'a> {
    idp: &'a FakeIdp,
    tls: Channel,
    token: String,
    /// The principal id this person signed in as.
    pub(crate) id: String,
}

const SUB: &str = "approver";

impl<'a> Human<'a> {
    /// Signs `approver` in over the API's TLS listener and binds it `admin`, over the admin
    /// socket.
    pub(crate) async fn sign_in(idp: &'a FakeIdp, install: &Install, running: &Running) -> Self {
        let ca = std::fs::read_to_string(install.path("tls/ca.pem")).unwrap();
        let tls = api::tls(running.cfg.api.listen, &ca).await;
        let token = idp.mint(&idp.valid_claims(SUB, now_s())).unwrap();
        let id = accepted(&tls, &token, Duration::from_secs(5))
            .await
            .expect("the approver's token is accepted");
        let admin = api::admin(&running.cfg.api.admin_socket).await;
        api::bind_global(&admin, "admin", &id).await.unwrap();
        Self {
            idp,
            tls,
            token,
            id,
        }
    }

    /// `ApplyBundle` of `tar` over `expected` on `admin`'s socket, pre-approved by this person
    /// if the daemon asks for it (as `fort apply` does: try, then walk the step-up, then retry).
    pub(crate) async fn apply(
        &self,
        admin: &Channel,
        tar: Vec<u8>,
        expected: &str,
    ) -> Result<ApplyBundleResponse, tonic::Status> {
        self.apply_with(admin, tar, expected, false).await
    }

    /// [`Human::apply`], with the removal of projects confirmed when `allow_removals`.
    pub(crate) async fn apply_with(
        &self,
        admin: &Channel,
        tar: Vec<u8>,
        expected: &str,
        allow_removals: bool,
    ) -> Result<ApplyBundleResponse, tonic::Status> {
        match api::apply_with(admin, tar.clone(), expected, allow_removals).await {
            Err(s) if s.code() == Code::FailedPrecondition => {
                self.preapprove(tar.clone(), expected).await;
                api::apply_with(admin, tar, expected, allow_removals).await
            }
            other => other,
        }
    }

    /// A completed `PREAPPROVE` of `tar` over `expected`, signed in at the IdP.
    pub(crate) async fn preapprove(&self, tar: Vec<u8>, expected: &str) {
        let request = BeginApplyStepUpRequest {
            bundle: Some(BundleSource {
                format: BundleFormat::Tar.into(),
                archive: tar,
            }),
            expected_active_bundle_hash: expected.to_owned(),
            purpose: ApplyStepUpPurpose::Preapprove.into(),
            approver: String::new(),
        };
        let mut client = PolicyServiceClient::new(self.tls.clone());
        let begun = client
            .begin_apply_step_up(self.bearer(request))
            .await
            .expect("the pre-approval begins")
            .into_inner();
        assert!(
            self.idp.approve(&begun.user_code, SUB),
            "the IdP knows the user code"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let get = GetApplyStepUpRequest {
                challenge_id: begun.challenge_id.clone(),
                wait: Some(prost_types::Duration {
                    seconds: 2,
                    nanos: 0,
                }),
            };
            let got = client
                .get_apply_step_up(self.bearer(get))
                .await
                .expect("the challenge is readable")
                .into_inner();
            match ChallengeState::try_from(got.state) {
                Ok(ChallengeState::Completed) => return,
                Ok(ChallengeState::Waiting) => {}
                other => panic!("the pre-approval ended as {other:?}: {}", got.failure),
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the pre-approval never completed"
            );
        }
    }

    fn bearer<T>(&self, msg: T) -> Request<T> {
        let mut req = Request::new(msg);
        req.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", self.token).parse().unwrap(),
        );
        req
    }
}

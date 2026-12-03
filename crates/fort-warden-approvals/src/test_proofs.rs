//! Step-up proofs for the test world: Slack and OIDC decisions bound to one approval,
//! decision, scope and principal, and stored challenges.

use std::time::Duration;

use fort_core::approval::{
    Approval, BindingDigest, ChallengeState, Decision, GrantScope, StepUpChallenge, StepUpMethod,
};
use fort_core::identity::IssuerUrl;
use fort_core::local_auth::CredentialEpoch;
use fort_core::mcp::GrantHash;
use fort_core::stepup::{StepUpBinding, StepUpEvidence, StepUpProof};
use fort_core::{ApprovalId, ChallengeId, PrincipalId};
use fort_store::repos::StepUpRepo;

use crate::book::DecisionInput;
use crate::test_world::{World, fresh_ulid, issuer};

impl World {
    /// An active local account `n` (set up, permanent password), optionally holding
    /// `approvals:decide` on `projects`; with the epoch its sessions and challenges carry.
    pub(crate) async fn local_user(
        &self,
        n: u128,
        decide_on: Option<fort_core::identity::ProjectSet>,
    ) -> (PrincipalId, CredentialEpoch) {
        let account = fort_store::conformance::local_accounts::active(&*self.store, n)
            .await
            .unwrap();
        if let Some(set) = decide_on {
            self.perms
                .0
                .lock()
                .unwrap()
                .insert(account.principal_id, set);
        }
        (account.principal_id, account.credential_epoch)
    }

    /// [`Self::local_user`] for an account made before Fort kept a person (SPA-636): none is
    /// recorded.
    pub(crate) async fn unattested_local_user(
        &self,
        n: u128,
        decide_on: Option<fort_core::identity::ProjectSet>,
    ) -> (PrincipalId, CredentialEpoch) {
        use fort_store::conformance::local_accounts::{account, active_unit};
        let mut unit = account(n).unwrap();
        unit.person = None;
        let account = active_unit(&*self.store, &unit, n).await.unwrap();
        if let Some(set) = decide_on {
            self.perms
                .0
                .lock()
                .unwrap()
                .insert(account.principal_id, set);
        }
        (account.principal_id, account.credential_epoch)
    }

    /// Root records `person` for local account `p` (`AttestLocalPerson`, SPA-636).
    pub(crate) async fn attest_local(&self, p: PrincipalId, person: &str) {
        use fort_store::repos::LocalAccountRepo;
        use fort_store::types::{LocalPersonAttestation, OrgId};
        let unit = LocalPersonAttestation {
            org_id: OrgId::default(),
            principal_id: p,
            person: person.parse().unwrap(),
            by: fort_core::ActorRef::break_glass(0),
            now: self.now(),
        };
        self.store.attest_person(&unit).await.unwrap();
    }

    /// An administrator's reset of local account `p`'s credential: its epoch moves on.
    pub(crate) async fn reset_local(&self, p: PrincipalId) {
        use fort_store::conformance::local_accounts::guard;
        use fort_store::repos::LocalAccountRepo;
        use fort_store::types::{LocalTemporaryReset, OrgId, PhcHash};
        let account = self
            .store
            .get_local(&OrgId::default(), &p)
            .await
            .unwrap()
            .unwrap();
        self.store
            .reset_temporary(&LocalTemporaryReset {
                guard: guard(&account),
                phc_hash: PhcHash("reset-temporary".into()),
                pepper_id: account.pepper_id.clone(),
                expires_at: self.now().saturating_add(Duration::from_hours(24)),
            })
            .await
            .unwrap();
    }

    /// A Slack decision by `who` on `approval`, bound to exactly that decision.
    pub(crate) fn slack(
        &self,
        approval: &Approval,
        who: PrincipalId,
        decision: Decision,
        scope: GrantScope,
    ) -> DecisionInput {
        let digest = binding(approval.id, approval.grant_hash, decision, scope, who);
        let proof = StepUpProof {
            challenge: None,
            method: StepUpMethod::Slack,
            principal: who,
            binding_digest: digest,
            verified_at: self.now(),
            auth_time: None,
            groups: Vec::new(),
            evidence: StepUpEvidence::Slack {
                team: "T0123".parse().unwrap(),
                user: "U0123".parse().unwrap(),
                message_ts: format!("m-{}-{who}-{decision}-{scope}", approval.id),
                action_ts: "1.2".to_owned(),
            },
        };
        self.input(approval, proof, decision, scope, digest)
    }

    /// An OIDC decision by `who` on `approval` over a stored waiting challenge bound to the same.
    pub(crate) async fn oidc(
        &self,
        approval: &Approval,
        who: PrincipalId,
        decision: Decision,
        scope: GrantScope,
    ) -> DecisionInput {
        let digest = binding(approval.id, approval.grant_hash, decision, scope, who);
        let c = self.challenge(approval, who, decision, scope, digest).await;
        self.oidc_with(approval, who, (decision, scope), c, digest)
    }

    /// A waiting challenge for `approval` by `who` whose row carries `digest`.
    pub(crate) async fn challenge(
        &self,
        approval: &Approval,
        who: PrincipalId,
        decision: Decision,
        scope: GrantScope,
        digest: BindingDigest,
    ) -> ChallengeId {
        let id = ChallengeId::from_ulid(fresh_ulid());
        let c = StepUpChallenge {
            local_credential_epoch: None,

            id,
            approval_id: approval.id,
            principal_id: who,
            decision,
            scope,
            grant_hash: approval.grant_hash,
            nonce: "n0nce".to_owned(),
            method: StepUpMethod::OidcDevice { issuer: issuer() },
            binding_digest: digest,
            state: ChallengeState::Waiting,
            failure: None,
            created_at: self.now(),
            expires_at: self.now().saturating_add(Duration::from_mins(10)),
            consumed_at: None,
        };
        StepUpRepo::create(&*self.store, &c, 3).await.unwrap();
        id
    }

    /// A local-password decision by `who` (an active local account at `epoch`) on `approval`,
    /// over a stored waiting local challenge bound to the same decision.
    pub(crate) async fn local(
        &self,
        approval: &Approval,
        who: PrincipalId,
        epoch: CredentialEpoch,
        ds: (Decision, GrantScope),
    ) -> DecisionInput {
        self.try_local(approval, who, epoch, ds).await.unwrap()
    }

    /// As [`Self::local`], but the store's refusal to create the challenge is returned.
    pub(crate) async fn try_local(
        &self,
        approval: &Approval,
        who: PrincipalId,
        epoch: CredentialEpoch,
        (decision, scope): (Decision, GrantScope),
    ) -> Result<DecisionInput, fort_store::StoreError> {
        let digest = binding(approval.id, approval.grant_hash, decision, scope, who);
        let id = ChallengeId::from_ulid(fresh_ulid());
        let c = StepUpChallenge {
            local_credential_epoch: Some(epoch),
            id,
            approval_id: approval.id,
            principal_id: who,
            decision,
            scope,
            grant_hash: approval.grant_hash,
            nonce: "n0nce".to_owned(),
            method: StepUpMethod::LocalPassword,
            binding_digest: digest,
            state: ChallengeState::Waiting,
            failure: None,
            created_at: self.now(),
            expires_at: self.now().saturating_add(Duration::from_mins(2)),
            consumed_at: None,
        };
        StepUpRepo::create(&*self.store, &c, 3).await?;
        let proof = StepUpProof {
            challenge: Some(id),
            method: StepUpMethod::LocalPassword,
            principal: who,
            binding_digest: digest,
            verified_at: self.now(),
            auth_time: None,
            groups: Vec::new(),
            evidence: StepUpEvidence::LocalPassword {
                credential_epoch: epoch,
            },
        };
        Ok(self.input(approval, proof, decision, scope, digest))
    }

    /// An OIDC proof over challenge `c`, bound to `(approval, d, s, p)`; `expected` as the API passes it.
    pub(crate) fn oidc_with(
        &self,
        approval: &Approval,
        who: PrincipalId,
        (decision, scope): (Decision, GrantScope),
        challenge: ChallengeId,
        expected: BindingDigest,
    ) -> DecisionInput {
        let proof = StepUpProof {
            challenge: Some(challenge),
            method: StepUpMethod::OidcDevice { issuer: issuer() },
            principal: who,
            binding_digest: binding(approval.id, approval.grant_hash, decision, scope, who),
            verified_at: self.now(),
            auth_time: Some(self.now()),
            groups: Vec::new(),
            evidence: StepUpEvidence::Oidc {
                issuer: IssuerUrl::new("https://idp.example.com").unwrap(),
                subject: "s".to_owned(),
                id_token_sha256: [9; 32],
                nonce_echoed: true,
                acr: None,
            },
        };
        self.input(approval, proof, decision, scope, expected)
    }

    fn input(
        &self,
        approval: &Approval,
        proof: StepUpProof,
        decision: Decision,
        scope: GrantScope,
        expected: BindingDigest,
    ) -> DecisionInput {
        DecisionInput {
            approval_id: approval.id,
            decision,
            scope,
            comment: None,
            proof,
            expected,
            now: self.now(),
        }
    }
}

pub(crate) fn binding(
    id: ApprovalId,
    grant_hash: GrantHash,
    decision: Decision,
    grant_scope: GrantScope,
    principal: PrincipalId,
) -> BindingDigest {
    StepUpBinding {
        approval_id: id,
        grant_hash,
        decision,
        grant_scope,
        principal,
    }
    .digest()
}

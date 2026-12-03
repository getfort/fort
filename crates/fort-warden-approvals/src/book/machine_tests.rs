//! `apr_state_machine_property` (design/03 §7.3): random event sequences against the book and
//! the store, checked against a reference model after every step. Decisions and refusals are
//! committed the way M05b and M05d will: store first, then the book's after-commit hooks.

use std::collections::BTreeMap;
use std::sync::Arc;

use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{ApprovalState, GrantKey, GrantScope};
use fort_core::{ApprovalId, GrantId, OrgId};
use fort_store::types::ApprovalFilter;
use proptest::prelude::*;
use ulid::Ulid;

use super::test_store::{Rig, T0, agent, ask, at, decision, key_of};
use super::{ConsumeOutcome, OpenOutcome};
use crate::model::{ApprovalStep, new_grant};

const CALLS: u8 = 3;

#[derive(Clone, Copy, Debug)]
enum Ev {
    Open(u8),
    Approve(u8, bool),
    Deny(u8),
    Refuse(u8),
    Consume(u8),
    Advance(u16),
    Restart,
}

fn events() -> impl Strategy<Value = Ev> {
    prop_oneof![
        3 => (0..CALLS).prop_map(Ev::Open),
        2 => (0..CALLS, any::<bool>()).prop_map(|(c, run)| Ev::Approve(c, run)),
        1 => (0..CALLS).prop_map(Ev::Deny),
        1 => (0..CALLS).prop_map(Ev::Refuse),
        3 => (0..CALLS).prop_map(Ev::Consume),
        1 => (1u16..1200).prop_map(Ev::Advance),
        1 => Just(Ev::Restart),
    ]
}

/// What the book must show for one call.
#[derive(Clone, Debug, Default)]
struct Call {
    pending: Option<(ApprovalId, i64)>,
    /// Every grant of the call, oldest first: the book uses the first usable one.
    grants: Vec<(GrantId, u32, i64)>,
    declined: Option<(ApprovalId, i64)>,
}

impl Call {
    fn live(&self, now: i64) -> Option<GrantId> {
        let mut usable = self
            .grants
            .iter()
            .filter(|(_, left, exp)| *left > 0 && *exp > now);
        usable.next().map(|(id, _, _)| *id)
    }
}

struct World {
    rig: Rig,
    cfg: ApprovalsConfig,
    now: i64,
    calls: BTreeMap<u8, Call>,
    terminal: BTreeMap<ApprovalId, ApprovalState>,
    next: u128,
}

impl World {
    fn key(call: u8) -> GrantKey {
        let a = ask(agent(1), 1, call);
        GrantKey {
            agent_id: a.agent_id,
            generation: a.generation,
            grant_hash: a.grant_hash,
        }
    }

    async fn step(&mut self, ev: Ev) {
        let now = at(self.now);
        match ev {
            Ev::Open(c) => {
                let out = self
                    .rig
                    .book
                    .open_or_reuse(ask(agent(1), 1, c), now)
                    .await
                    .unwrap();
                let slot = self.calls.entry(c).or_default();
                match (slot.pending, out) {
                    (Some((id, _)), o) => assert_eq!(o, OpenOutcome::Reused(id)),
                    (None, OpenOutcome::Opened(id)) => {
                        let exp = self.rig.store.mem().approvals[&id].expires_at.as_millis();
                        slot.pending = Some((id, exp));
                    }
                    (None, o) => panic!("expected a new approval, got {o:?}"),
                }
            }
            Ev::Approve(c, run) => self.decide(c, Some(run)),
            Ev::Deny(c) => self.decide(c, None),
            Ev::Refuse(c) => {
                let Some((id, _)) = self.calls.entry(c).or_default().pending.take() else {
                    return;
                };
                self.rig.store.edit(|m| {
                    m.approvals.get_mut(&id).unwrap().state = ApprovalState::Refused;
                });
                assert!(self.rig.book.settle(id, ApprovalStep::Refuse).is_some());
                self.terminal.insert(id, ApprovalState::Refused);
            }
            Ev::Consume(c) => self.consume(c).await,
            Ev::Advance(secs) => {
                self.now += i64::from(secs) * 1000;
                self.rig.book.expire_due(at(self.now)).await.unwrap();
                self.forget_due();
            }
            Ev::Restart => {
                let store = Arc::clone(&self.rig.store);
                self.rig = Rig::over(store, self.cfg.clone());
                self.rig.book.rebuild(now).await.unwrap();
                self.forget_due();
            }
        }
    }

    /// Commits a decision on the pending approval of `c`: `Some(run)` approves, `None` denies.
    fn decide(&mut self, c: u8, approve: Option<bool>) {
        let slot = self.calls.entry(c).or_default();
        let Some((id, exp)) = slot.pending else {
            return;
        };
        if exp <= self.now {
            return; // the store refuses a decision after expiry (APR-005)
        }
        let a = self.rig.store.mem().approvals[&id].clone();
        let now = at(self.now);
        self.next += 1;
        let gid = GrantId::from_ulid(Ulid::from_parts(5, self.next));
        let grant = approve.map(|run| {
            let scope = if run {
                GrantScope::Run
            } else {
                GrantScope::Once
            };
            new_grant(&a, scope, gid, now, &self.cfg).unwrap()
        });
        self.rig.store.commit_decision(id, grant.as_ref(), now);
        slot.pending = None;
        if let Some(g) = grant {
            let left = self
                .rig
                .book
                .settle(id, ApprovalStep::Approve { quorum_met: true });
            assert!(left.is_some());
            self.rig.book.grants.insert(&g, &a);
            slot.grants
                .push((g.id, g.remaining_uses, g.expires_at.as_millis()));
            self.terminal.insert(id, ApprovalState::Approved);
        } else {
            assert!(self.rig.book.settle(id, ApprovalStep::Deny).is_some());
            let cooldown = self.cfg.declined_cooldown.get();
            self.rig.book.declined.insert(key_of(&a), id, now, cooldown);
            let until = self.now + i64::try_from(cooldown.as_millis()).unwrap();
            slot.declined = Some((id, until));
            self.terminal.insert(id, ApprovalState::Denied);
        }
    }

    async fn consume(&mut self, c: u8) {
        let now = at(self.now);
        let found = self.rig.book.lookup_grant(&Self::key(c), now);
        let slot = self.calls.entry(c).or_default();
        assert_eq!(found.map(|g| g.id), slot.live(self.now));
        let Some(g) = found else {
            return;
        };
        self.next += 1;
        let out = self
            .rig
            .book
            .consume_all(&[g], decision(self.next), now)
            .await
            .unwrap();
        assert_eq!(out, ConsumeOutcome::Consumed(vec![g.id]));
        if let Some((_, left, _)) = slot.grants.iter_mut().find(|(id, _, _)| *id == g.id) {
            *left -= 1;
        }
    }

    /// The model's view after an expiry pass: due approvals expired, due grants gone.
    fn forget_due(&mut self) {
        let now = self.now;
        for slot in self.calls.values_mut() {
            if let Some((id, exp)) = slot.pending
                && exp <= now
            {
                slot.pending = None;
                self.terminal.insert(id, ApprovalState::Expired);
            }
            slot.grants.retain(|(_, left, exp)| *left > 0 && *exp > now);
        }
    }

    fn check(&self) {
        let now = at(self.now);
        let mem = self.rig.store.mem();
        for (id, state) in &self.terminal {
            assert_eq!(mem.approvals[id].state, *state, "a terminal state changed");
        }
        let filter = ApprovalFilter {
            org: OrgId::default(),
            project: None,
            agent: None,
            state: None,
        };
        let indexed: Vec<ApprovalId> = self
            .rig
            .book
            .pending_snapshot(&filter)
            .iter()
            .map(|a| a.id)
            .collect();
        let mut stored: Vec<ApprovalId> = mem
            .approvals
            .values()
            .filter(|a| a.state == ApprovalState::Pending)
            .map(|a| a.id)
            .collect();
        stored.sort();
        assert_eq!(indexed, stored, "index and store disagree on pending");
        for c in 0..CALLS {
            let slot = self.calls.get(&c).cloned().unwrap_or_default();
            let pending_for_key = mem
                .approvals
                .values()
                .filter(|a| a.state == ApprovalState::Pending && key_of(a) == Self::key(c))
                .count();
            assert!(
                pending_for_key <= 1,
                "two pending approvals for one call (ENF-008)"
            );
            assert_eq!(pending_for_key == 1, slot.pending.is_some());
            let found = self.rig.book.lookup_grant(&Self::key(c), now);
            assert_eq!(found.map(|g| g.id), slot.live(self.now));
            let declined = slot.declined.filter(|(_, until)| *until > self.now);
            let blocked = self.rig.book.declined(&Self::key(c), now);
            assert_eq!(blocked, declined.map(|(id, _)| id));
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// contract: APR-004, APR-005, ENF-007, ENF-008, ENF-018, APR-014 (book side).
    #[test]
    fn apr_state_machine_property(seq in proptest::collection::vec(events(), 1..48)) {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            let cfg = ApprovalsConfig {
                open_rate_per_agent_per_min: 600,
                ..ApprovalsConfig::default()
            };
            let mut w = World {
                rig: Rig::new(cfg.clone()),
                cfg,
                now: T0,
                calls: BTreeMap::new(),
                terminal: BTreeMap::new(),
                next: 0,
            };
            for ev in seq {
                w.step(ev).await;
                w.check();
            }
        });
    }
}

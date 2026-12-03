//! A widening history committed through the live path (SPA-636, APR-003 rule a'), for the
//! schema-13 backfill's parity test: the SQLite test commits it, clears what the live path wrote,
//! runs the backfill on the same rows, and compares (Codex P0 on #441).
//!
//! Applies, each on the bundle before it, in project `proj`:
//! 1. Alice pre-approves adding agents `x` and `y` (a widening that names both);
//! 2. Bob pre-approves a tool server's new credential (a widening that names only the project)
//!    and changes no agent;
//! 3. a robot changes `x`'s rules (no widening);
//! 4. Carol pre-approves widening `y`.
//!
//! The live path leaves `x` widened by 1 and `y` by 4; [`widen_x_again`] is a fifth apply, Dave's
//! widening of `x`, and [`mixed`] a sixth and seventh: Erin pre-approves widening `y` and
//! narrowing `x`, then a robot changes `x` (Codex P1, round 2). [`random`] commits a random
//! history for the parity property test.
use super::applies::{id, preapproved, stage};
use super::fixtures::{ALL_SECTIONS, agent, bundle, draft, hashes, ulid};
use super::{Ctx, Failure};
use crate::repos::{AgentRepo, BundleRepo};
use crate::types::{CommitApply, Desired, DesiredAgent, DesiredProject};
use fort_core::ledger::payload::AgentChange::{Added, Changed};
use fort_core::ledger::payload::AgentSection;
use fort_core::runtime::ApplyId;
use fort_core::{AgentId, OrgId, PrincipalId};

const CASE: &str = "widening_history";

/// Apply `n` of the history.
pub fn apply(n: u8) -> ApplyId {
    id(n.into())
}

/// A stored diff whose changes are `changes` (a JSON array), as fort-api's envelope keeps it.
fn envelope(changes: &str) -> String {
    format!(r#"{{"diff":{{"changes":{changes}}},"response_pb":"","noop":false}}"#)
}

fn widen(agent: &str) -> String {
    format!(r#"{{"class":"widening","project":"proj","agent":{agent}}}"#)
}

/// Commits apply `n`, pre-approved by principal `by` when given, with `changes` as its diff.
async fn commit<S: BundleRepo>(
    s: &S,
    n: u8,
    by: Option<u128>,
    changes: &str,
    agents: Vec<DesiredAgent>,
) -> Result<fort_core::gate::AgentIds, Failure> {
    commit_at(s, n, by, changes, agents, i64::from(n)).await
}

/// [`commit`] with the commit's clock at `T0 + at`, which may run backward.
async fn commit_at<S: BundleRepo>(
    s: &S,
    n: u8,
    by: Option<u128>,
    changes: &str,
    agents: Vec<DesiredAgent>,
    at: i64,
) -> Result<fort_core::gate::AgentIds, Failure> {
    let previous = match n {
        1 => None,
        _ => Some(bundle(n - 1, CASE)?.hash),
    };
    let mut staged = stage(n, previous, None, CASE)?;
    staged.diff_json = envelope(changes);
    s.stage_apply(staged).await.ctx(CASE)?;
    let record = match by {
        Some(p) => preapproved(n, previous, PrincipalId::from_ulid(ulid(p)), CASE)?,
        None => draft(CASE)?,
    };
    let c = CommitApply {
        apply_id: apply(n),
        org_id: OrgId::default(),
        projects: vec![DesiredProject {
            name: fort_core::policy_ir::ProjectName::new("proj").ctx(CASE)?,
            desired: Desired::Present,
        }],
        agents,
        tool_servers: vec![],
        labels: vec![],
        record,
        now: super::fixtures::at(super::fixtures::T0 + at),
    };
    Ok(s.commit_apply(c).await.ctx(CASE)?.1)
}

/// Commits applies 1 to 4; returns the ids of `x` and `y`.
pub async fn history<S: BundleRepo + AgentRepo>(s: &S) -> Result<(AgentId, AgentId), Failure> {
    let both = format!("[{},{}]", widen(r#""x""#), widen(r#""y""#));
    let ids = commit(
        s,
        1,
        Some(901),
        &both,
        vec![
            agent(("proj", "x"), hashes(1), Some(Added), ALL_SECTIONS, CASE)?,
            agent(("proj", "y"), hashes(1), Some(Added), ALL_SECTIONS, CASE)?,
        ],
    )
    .await?;
    let named = |name: &str| {
        ids.iter()
            .find(|(k, _)| k.agent.as_str() == name)
            .map(|(_, r)| r.id)
            .ctx(CASE)
    };
    let (x, y) = (named("x")?, named("y")?);
    commit(s, 2, Some(902), &format!("[{}]", widen("null")), vec![]).await?;
    let rules = |name| {
        agent(
            ("proj", name),
            hashes(1),
            Some(Changed),
            &[AgentSection::Rules],
            CASE,
        )
    };
    commit(s, 3, None, "[]", vec![rules("x")?]).await?;
    commit(
        s,
        4,
        Some(903),
        &format!("[{}]", widen(r#""y""#)),
        vec![rules("y")?],
    )
    .await?;
    Ok((x, y))
}

/// Apply 5: Dave pre-approves widening `x`.
pub async fn widen_x_again<S: BundleRepo>(s: &S) -> Result<(), Failure> {
    let rules = agent(
        ("proj", "x"),
        hashes(1),
        Some(Changed),
        &[AgentSection::Rules],
        CASE,
    )?;
    commit(
        s,
        5,
        Some(904),
        &format!("[{}]", widen(r#""x""#)),
        vec![rules],
    )
    .await?;
    Ok(())
}

/// Applies 6 and 7: Erin pre-approves widening `y` and narrowing `x`; a robot changes `x`.
pub async fn mixed<S: BundleRepo>(s: &S) -> Result<(), Failure> {
    let rules = |name| {
        agent(
            ("proj", name),
            hashes(1),
            Some(Changed),
            &[AgentSection::Rules],
            CASE,
        )
    };
    let both = format!(
        r#"[{},{{"class":"narrowing","project":"proj","agent":"x"}}]"#,
        widen(r#""y""#)
    );
    commit(s, 6, Some(905), &both, vec![rules("x")?, rules("y")?]).await?;
    commit(s, 7, None, "[]", vec![rules("x")?]).await?;
    Ok(())
}

/// A small deterministic generator (xorshift), so a failing seed reruns the same history.
struct Rng(u64);

impl Rng {
    fn next(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// A random history from `seed`: up to eight applies over agents `a`, `b` and `c`, each apply
/// changing some of them, with or without a proof, its diff naming what it changed (`widening`
/// or `narrowing`), and sometimes an `other` entry, no entry at all (a reorder the display diff
/// omits) or a project-level entry (a tool server's change), with a clock that may run backward.
/// Returns the agents and whether every proof-bearing diff named every agent it changed as
/// `widening` or `narrowing` (then the backfill's widener must equal the live path's).
pub async fn random<S: BundleRepo>(s: &S, seed: u64) -> Result<(Vec<AgentId>, bool), Failure> {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let names = ["a", "b", "c"];
    let mut made = [false; 3];
    let mut ids = Vec::new();
    let mut exact = true;
    let steps = 2 + rng.next(7);
    for n in 1..=u8::try_from(steps).ctx(CASE)? {
        let proof = rng.next(2) == 0;
        let mut agents = Vec::new();
        let mut changes = Vec::new();
        for (i, (name, seen)) in names.iter().zip(made.iter_mut()).enumerate() {
            if !(n == 1 && i == 0) && rng.next(2) == 0 {
                continue;
            }
            let change = if *seen { Changed } else { Added };
            *seen = true;
            agents.push(agent(
                ("proj", name),
                hashes(n),
                Some(change),
                ALL_SECTIONS,
                CASE,
            )?);
            let class = match (proof, rng.next(6)) {
                (true, 0) => "other",
                // A reorder of the agent's rules: a change the display diff does not list
                // (Codex P0 on #441, round 3).
                (true, 1) => "",
                (true, 2 | 3) => "widening",
                _ => "narrowing",
            };
            exact &= !(proof && matches!(class, "other" | ""));
            if !class.is_empty() {
                changes.push(format!(
                    r#"{{"class":"{class}","project":"proj","agent":"{name}"}}"#
                ));
            }
        }
        if rng.next(4) == 0 {
            exact &= !proof;
            changes.push(widen("null"));
        }
        let by = proof.then_some(910 + u128::from(n));
        let at = 100 + i64::from(n) * 10 - i64::try_from(rng.next(25)).ctx(CASE)?;
        let got = commit_at(s, n, by, &format!("[{}]", changes.join(",")), agents, at).await?;
        for (k, r) in got {
            if !ids.contains(&r.id) && names.contains(&k.agent.as_str()) {
                ids.push(r.id);
            }
        }
    }
    Ok((ids, exact))
}

//! RTM-008 as a property over random desired/observed pairs (design/06 §3.5).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::struct_excessive_bools,
    clippy::many_single_char_names
)]

mod support;

use fort_core::approval::StopScope;
use fort_core::runtime::{PolicyLoadStatus, SandboxPhase};
use fort_reconciler::model::{DesiredAgent, Governance, ObservedAgent, Readiness};
use fort_reconciler::plan::{Action, plan};
use fort_reconciler::state::{ALL, transition_allowed};
use fort_store::types::AgentStatus;
use proptest::prelude::*;
use support::*;

const PHASES: [SandboxPhase; 9] = [
    SandboxPhase::Provisioning,
    SandboxPhase::Starting,
    SandboxPhase::Ready,
    SandboxPhase::Stopping,
    SandboxPhase::Stopped,
    SandboxPhase::Completed,
    SandboxPhase::Error,
    SandboxPhase::Deleting,
    SandboxPhase::Unknown,
];

#[derive(Debug, Clone)]
struct Case {
    status: usize,
    live: bool,
    seen: Option<usize>,
    present: bool,
    stopped: bool,
    governance: u8,
    known: bool,
    hashes: (u8, u8),
    restarts: u32,
    loaded: bool,
}

fn case() -> impl Strategy<Value = Case> {
    (
        (
            0..ALL.len(),
            any::<bool>(),
            proptest::option::of(0..PHASES.len()),
        ),
        (any::<bool>(), any::<bool>(), 0_u8..3, any::<bool>()),
        ((1_u8..3, 1_u8..3), 0_u32..12, any::<bool>()),
    )
        .prop_map(
            |(
                (status, live, seen),
                (present, stopped, governance, known),
                (hashes, restarts, loaded),
            )| Case {
                status,
                live,
                seen,
                present,
                stopped,
                governance,
                known,
                hashes,
                restarts,
                loaded,
            },
        )
}

fn build(c: &Case) -> (DesiredAgent, ObservedAgent) {
    let mut r = record(ALL[c.status], 1, hashes(c.hashes.0, c.hashes.1));
    r.desired = if c.present {
        fort_store::types::Desired::Present
    } else {
        fort_store::types::Desired::Absent
    };
    let stop = c.stopped.then_some(StopScope::All);
    let d = DesiredAgent::new(r.clone(), stop, |_| None);
    let mut o = ready();
    o.governance = [
        Governance::Governed,
        Governance::Ungoverned,
        Governance::Unknown,
    ][usize::from(c.governance)];
    o.readiness = if c.known {
        Readiness::Known
    } else {
        Readiness::Unknown
    };
    if c.live {
        o.sandbox = Some(sandbox_row(&r, hashes(1, 1)));
        o.runtime = c.seen.map(|i| {
            let mut rt = runtime(PHASES[i]);
            rt.restart_count = c.restarts;
            rt
        });
        let status = if c.loaded {
            PolicyLoadStatus::Loaded
        } else {
            PolicyLoadStatus::Pending
        };
        o.policy = Some(policy(status));
    }
    (d, o)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn rtm_008_planner_property(c in case()) {
        // contract: RTM-008
        let (d, o) = build(&c);
        let p = plan(&d, &o, at(1_000), &cfg());
        let creates = p.actions.iter().any(|a| matches!(a, Action::CreateAgent { .. }));
        prop_assert!(!(creates && (o.sandbox.is_some() || o.open_op.is_some())), "never two incarnations: {p:?}");
        if d.record.status == AgentStatus::Deleted {
            prop_assert!(p.actions.is_empty() && p.next.is_none(), "deleted is absorbing");
        }
        if let Some(next) = &p.next {
            prop_assert!(transition_allowed(d.record.status, next.status), "{:?} -> {:?}", d.record.status, next.status);
        }
        if p.actions.contains(&Action::Start) {
            prop_assert!(d.stop.is_none() && o.governance == Governance::Governed, "a stop always wins");
        }
    }
}

/// Every non-terminal status has some input that leaves it.
#[test]
fn rtm_008_every_status_has_an_exit() {
    // contract: RTM-008
    for (i, status) in ALL.iter().enumerate() {
        if *status == AgentStatus::Deleted {
            continue;
        }
        let exits = (0..4_u8).any(|variant| {
            let c = Case {
                status: i,
                live: variant != 1,
                seen: Some([2, 4, 6, 2][usize::from(variant)]),
                present: variant != 3,
                stopped: variant == 2,
                governance: 0,
                known: true,
                hashes: (1, 1),
                restarts: 0,
                loaded: true,
            };
            let (d, o) = build(&c);
            plan(&d, &o, at(1_000), &cfg())
                .next
                .is_some_and(|n| n.status != *status)
        });
        assert!(exits, "{status:?} has no exit");
    }
}

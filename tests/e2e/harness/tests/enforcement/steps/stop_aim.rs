//! Moving the stop's aim after a missed cycle (SPA-681). The calibration runs predict the attempt
//! run's handshake well, but the attempt drifts from them: on GitHub's runners its handshake came
//! 50–120 ms later than calibrated whenever the stop applied first (release run 45590663026), and
//! so after OpenShell had torn the sandbox down (80–170 ms after `stop_applied`). Each missed
//! cycle therefore records where its attempt's handshake actually landed, and the next cycle
//! shifts its aim by the median of those errors. Only the aim moves: every cycle's checks stay
//! the same.

use crate::ledger::Ocsf;

use super::stop_timing::{AIM_MS, plan};

/// The first `stop_timing::plan` lead, before any cycle has measured how long a stop takes to
/// apply. Measured on GitHub's runners: 170–210 ms (the old 500 ms lost the first cycle).
pub const FIRST_LEAD_MS: u64 = 200;
/// From the MCP opening (the first OCSF event for the relay host) to its `initialize`: the median
/// of the calibration runs on an arm64 runner (20–40 ms, a few up to 106 ms).
pub const OPEN_TO_INIT_MS: u64 = 33;
/// How long after `stop_applied` the stopped sandbox still reaches the gate ("about the first
/// 100 ms", `stop_timing`'s own measure). A handshake seen nowhere came after that.
pub const TEARDOWN_MS: u64 = 100;
/// How much later to aim, at least, after a cycle in which nothing of the attempt arrived.
pub const UNSEEN_STEP_MS: i64 = 40;
/// The relay host every MCP opening goes to.
const RELAY_HOST: &str = "host.openshell.internal";

/// Where a missed attempt's handshake landed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Landed {
    /// Its `initialize` reached the gate (at this ms).
    Handshake(u64),
    /// Only its MCP opening was seen (at this ms), not its `initialize`.
    Opened(u64),
    /// Nothing of its MCP traffic arrived.
    Unseen,
}

/// The first OCSF event of `sandbox`'s traffic to the relay host at or after `from_ms`: a DNS
/// mapping, a CONNECT or an L7 decision, which open every run's MCP connection.
pub fn opening(events: &[Ocsf], sandbox: &str, from_ms: u64) -> Option<u64> {
    events
        .iter()
        .filter(|o| o.sandbox == sandbox && o.time >= from_ms)
        .filter(|o| o.host == RELAY_HOST || o.message.contains(RELAY_HOST))
        .map(|o| o.time)
        .min()
}

/// What a cycle's evidence says about its attempt: the `initialize` (from the gate's decisions),
/// else the opening (from OCSF), else nothing.
pub fn landed(handshake: Option<u64>, opened: Option<u64>) -> Landed {
    match (handshake, opened) {
        (Some(h), _) => Landed::Handshake(h),
        (None, Some(o)) => Landed::Opened(o),
        (None, None) => Landed::Unseen,
    }
}

/// How much later (ms, negative: earlier) the attempt's `initialize` came than `predicted`. When
/// nothing arrived it came after the teardown, so at least that, and at least
/// [`UNSEEN_STEP_MS`].
pub fn error(landed: Landed, predicted: u64, applied: u64) -> i64 {
    let diff =
        |t: u64| i64::try_from(t).unwrap_or(i64::MAX) - i64::try_from(predicted).unwrap_or(0);
    match landed {
        Landed::Handshake(h) => diff(h),
        Landed::Opened(o) => diff(o.saturating_add(OPEN_TO_INIT_MS)),
        Landed::Unseen => diff(applied.saturating_add(TEARDOWN_MS)).max(UNSEEN_STEP_MS),
    }
}

/// The shift for the next aim: the median of the missed attempts' errors (0 before any).
pub fn shift(errors: &[i64]) -> i64 {
    let mut sorted = errors.to_vec();
    sorted.sort_unstable();
    match sorted.as_slice() {
        [] => 0,
        many if many.len() % 2 == 0 => {
            let mid = many.len() / 2;
            i64::midpoint(many[mid - 1], many[mid])
        }
        many => many[many.len() / 2],
    }
}

/// The aim across cycles: the lead (how long before the aimed `stop_applied` the stop command
/// goes out) and the missed attempts' errors.
#[derive(Debug, Clone)]
pub struct Aim {
    /// The current lead, ms.
    pub lead: u64,
    errors: Vec<i64>,
}

impl Default for Aim {
    fn default() -> Self {
        Self {
            lead: FIRST_LEAD_MS,
            errors: Vec::new(),
        }
    }
}

impl Aim {
    /// The current shift ([`shift`] of the errors so far).
    pub fn shift(&self) -> i64 {
        shift(&self.errors)
    }

    /// For a run asked for at `start_at`: when the stop command goes out, when `stop_applied` is
    /// aimed, and where the calibrations alone put the handshake. `None` without a measurement.
    pub fn plan(&self, start_at: u64, delays: &[u64]) -> Option<(u64, u64, u64)> {
        let s = self.shift();
        let (begin, aimed) = plan(start_at.saturating_add_signed(s), delays, self.lead)?;
        Some((begin, aimed, (aimed + AIM_MS).saturating_add_signed(-s)))
    }

    /// A missed cycle: its attempt's [`error`] is kept, and the lead moves by how far
    /// `stop_applied` came from its aim (later than aimed: start earlier next time, and the
    /// reverse).
    pub fn missed(&mut self, error: i64, (aimed, applied): (u64, u64)) {
        self.errors.push(error);
        let late = i64::try_from(applied).unwrap_or(0) - i64::try_from(aimed).unwrap_or(0);
        self.lead = self.lead.saturating_add_signed(late).clamp(100, 3_000);
    }
}

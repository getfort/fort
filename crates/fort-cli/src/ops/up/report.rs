//! The plan and progress text of `fort up`: stable, one line per item, no secret.

use std::io::Write;

use super::super::prereq::{CheckId, CheckResult, Outcome};
use super::StepReport;
use super::params::Params;

/// S01: one line per check; failures name their reason and whether they were overridden.
pub(crate) fn write_checks(out: &mut dyn Write, checks: &[CheckResult], overridden: &[CheckId]) {
    for c in checks {
        let id = c.id.as_str();
        let line = match &c.outcome {
            Outcome::Pass => format!("S01 pass {id}"),
            Outcome::Warn(w) => format!("S01 warn {id}: {w}"),
            Outcome::Fail(f) if overridden.contains(&c.id) => {
                format!("S01 FAIL {id}: {f} (overridden)")
            }
            Outcome::Fail(f) => format!("S01 FAIL {id}: {f}"),
        };
        let _ = writeln!(out, "{line}");
    }
}

/// S02: the resolved values with their source.
pub(crate) fn write_params(out: &mut dyn Write, p: &Params) {
    let (api, api_src) = p.api_addr;
    let (net, net_src) = p.tools_subnet;
    let _ = writeln!(out, "S02 api_addr {api} ({})", api_src.word());
    let _ = writeln!(out, "S02 tools_subnet {net} ({})", net_src.word());
    let _ = writeln!(out, "S02 docker0 {}", p.docker0_ip);
    let h = &p.hostname;
    let _ = writeln!(out, "S02 hostname {} ({})", h.name, h.source.word());
}

/// Each step's items, one line each.
pub(crate) fn write_steps(out: &mut dyn Write, steps: &[StepReport]) {
    for s in steps {
        for i in &s.items {
            let n = s.step.number();
            let line = if i.mode == 0 {
                format!("S{n:02} {} {}", i.change.word(), i.path)
            } else {
                let (u, g) = (i.user.name(), i.group.name());
                format!(
                    "S{n:02} {} {} {u}:{g} {:04o}",
                    i.change.word(),
                    i.path,
                    i.mode
                )
            };
            let _ = writeln!(out, "{line}");
        }
    }
}

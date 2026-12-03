//! Tests of the gate bench's pure parts (`benches/support/{ir,stats}.rs`), run by `cargo test`
//! and `cargo nextest` (`test = true`); the bench itself has no test harness.

mod support {
    pub mod ir;
    pub mod stats;
}

use std::process::ExitCode;
use std::time::Duration;

use support::ir::{agent_name, bench_ir};
use support::stats::{BUDGET, MIN_CPUS, Pace, Report, check_cpus, percentile, verdict};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[test]
fn percentile_of_one_sample() {
    let one = [ms(7)];
    assert_eq!(percentile(&one, 0.50), ms(7));
    assert_eq!(percentile(&one, 0.99), ms(7));
    assert_eq!(percentile(&[], 0.99), Duration::ZERO);
}

#[test]
fn percentile_of_two_samples() {
    let two = [ms(1), ms(9)];
    assert_eq!(percentile(&two, 0.50), ms(1));
    assert_eq!(percentile(&two, 0.99), ms(9));
}

#[test]
fn percentile_of_a_hundred_samples() {
    let hundred: Vec<Duration> = (1..=100).map(ms).collect();
    assert_eq!(percentile(&hundred, 0.50), ms(50));
    assert_eq!(percentile(&hundred, 0.99), ms(99));
    assert_eq!(percentile(&hundred, 1.0), ms(100));
}

#[test]
fn pace_slots() {
    let pace = Pace { rate: 200 };
    assert_eq!(pace.slot(0), Duration::ZERO);
    assert_eq!(pace.slot(1), ms(5));
    assert_eq!(pace.slot(200), ms(1000));
    assert_eq!(Pace { rate: 3 }.slot(1), Duration::from_nanos(333_333_333));
}

#[test]
fn report_sorts_and_prints() {
    let r = Report::of(vec![ms(3), ms(1), ms(2)], 0, 1);
    assert_eq!((r.calls, r.p50, r.p99, r.max), (3, ms(2), ms(3), ms(3)));
    assert_eq!(
        r.to_json(),
        r#"{"calls":3,"wrong":0,"p50_ms":2.000,"p99_ms":3.000,"max_ms":3.000,"secs":1}"#
    );
    let text = r.to_string();
    assert!(text.contains("p99   3.000 ms"), "{text}");
    assert!(!text.contains("over the 20 ms budget"), "{text}");
    let slow = Report::of(vec![BUDGET], 0, 1);
    assert!(slow.to_string().contains("over the 20 ms budget"));
}

// contract: ENF-009 (the bench's exit code: wrong calls fail; p99 over budget fails when enforced)
#[test]
fn exit_codes() {
    let report = |wrong, p99| Report::of(vec![p99], wrong, 1);
    let fast = ms(19);
    assert_eq!(verdict(&report(0, fast), true), ExitCode::SUCCESS);
    assert_eq!(verdict(&report(0, BUDGET), false), ExitCode::SUCCESS);
    assert_eq!(verdict(&report(0, BUDGET), true), ExitCode::from(2));
    assert_eq!(verdict(&report(1, fast), true), ExitCode::from(1));
    assert_eq!(verdict(&report(1, BUDGET), true), ExitCode::from(1));
}

// contract: ENF-009 (a call that never came back is wrong, so the run fails: review round 1)
#[test]
fn missing_calls_are_wrong() {
    let report = Report::of(vec![ms(1), ms(2), ms(3)], 0, 1);
    assert_eq!(report.clone().expecting(3).wrong, 0);
    let short = report.expecting(5);
    assert_eq!((short.calls, short.wrong), (3, 2));
    assert_eq!(verdict(&short, false), ExitCode::from(1));
}

// contract: ENF-009 (an enforcing run on too few CPUs is a setup error, never a verdict: SPA-672)
#[test]
fn enforcing_runs_need_four_cpus() {
    assert_eq!(MIN_CPUS, 4);
    assert!(check_cpus(2, true).unwrap_err().contains("at least 4 CPUs"));
    assert!(check_cpus(3, true).is_err());
    assert!(check_cpus(4, true).is_ok());
    assert!(check_cpus(2, false).is_ok());
}

#[test]
fn bench_ir_has_twenty_agents_named_for_themselves() {
    let ir = bench_ir(20).unwrap();
    let sre = ir.projects.values().next().unwrap();
    let names: Vec<String> = sre.agents.keys().map(ToString::to_string).collect();
    let expected: Vec<String> = (1..=20).map(agent_name).collect();
    assert_eq!(names, expected);
    for (name, agent) in &sre.agents {
        let text = serde_json::to_string(agent).unwrap();
        assert!(text.contains(&format!("sre/agents/{name}#change-needs-approval")));
        assert!(
            !text.contains("sre-agent\""),
            "{name} still names sre-agent"
        );
        assert!(
            !text.contains("sre-agent#"),
            "{name} still names sre-agent's rules"
        );
        assert_eq!(agent.key.agent.to_string(), *name.to_string());
    }
    assert_eq!(agent_name(7), "sre-agent-07");
}

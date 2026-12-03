//! The doctor hook for `fort up` tests: D07 is judged by the real check over the record `up` hands
//! in, every other row is a scripted `ok` unless a test sets it, and every record given is kept.

#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::sync::Mutex;

use fort_cli::ops::doctor::{
    Check, Ctx as DoctorCtx, Level, Report, RunFlags, Versions, run_with_record_flags,
};
use fort_cli::ops::up::{DoctorHook, UpCtx, UpError};
use fort_config::install_record::InstallRecord;

use super::FakeSys;

/// A scripted result for one check.
#[derive(Clone)]
pub struct Row {
    pub id: &'static str,
    pub level: Level,
    pub detail: String,
    pub fix: String,
}

#[derive(Default)]
pub struct ScriptedDoctor {
    /// Rows to report instead of the scripted `ok`.
    pub rows: Mutex<Vec<Row>>,
    /// Every record the hook was given, in order.
    pub seen: Mutex<Vec<InstallRecord>>,
    /// The real D07 result for each record.
    pub d07: Mutex<Vec<Level>>,
    /// Whether `up.pending` held the `record` word when each check ran.
    pub marker: Mutex<Vec<bool>>,
    /// The run flags `up` passed each time (M25e).
    pub flags: Mutex<Vec<RunFlags>>,
}

impl ScriptedDoctor {
    /// Reports `id` with `level` from now on.
    pub fn set(&self, id: &'static str, level: Level, detail: &str, fix: &str) {
        self.rows.lock().unwrap().push(Row {
            id,
            level,
            detail: detail.into(),
            fix: fix.into(),
        });
    }

    pub fn clear(&self) {
        self.rows.lock().unwrap().clear();
    }

    /// How many times the hook ran.
    pub fn calls(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

impl DoctorHook for FakeSys {
    fn check(
        &self,
        ctx: &UpCtx<'_>,
        record: &InstallRecord,
        flags: RunFlags,
    ) -> Result<Report, UpError> {
        let doctor = &self.1.doctor;
        doctor.seen.lock().unwrap().push(record.clone());
        let marked = std::fs::read_to_string(ctx.layout.path("/var/lib/fort/up.pending"))
            .is_ok_and(|t| t.lines().any(|l| l == "record"));
        doctor.marker.lock().unwrap().push(marked);
        doctor.flags.lock().unwrap().push(flags);
        let versions = ctx
            .rt
            .block_on(Versions::of(Err("no store in this test".into())));
        let before = self.cmds().len();
        self.lenient(true);
        let real = run_with_record_flags(
            &DoctorCtx {
                sys: ctx.sys,
                layout: &ctx.layout,
                rt: ctx.rt.clone(),
                api: Err("no fortd in this test".into()),
                store: Err("no store in this test".into()),
                versions: &versions,
                deep: false,
            },
            record.clone(),
            flags,
        );
        self.lenient(false);
        self.truncate_cmds(before);
        let rows = doctor.rows.lock().unwrap().clone();
        let checks = real
            .checks
            .iter()
            .map(|c| {
                if c.id == "D07" {
                    doctor.d07.lock().unwrap().push(c.result);
                    return c.clone();
                }
                match rows.iter().rev().find(|r| r.id == c.id) {
                    Some(r) => Check {
                        result: r.level,
                        detail: r.detail.clone(),
                        fix: r.fix.clone(),
                        ..c.clone()
                    },
                    None => Check {
                        result: Level::Ok,
                        detail: "scripted".into(),
                        fix: String::new(),
                        ..c.clone()
                    },
                }
            })
            .collect();
        Ok(Report::new(checks, real.schema))
    }
}

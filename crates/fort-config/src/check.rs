//! The violation collector every section's `validate` writes into. Validation reports every
//! problem at once (design/06 §5) and never stops at the first.

use std::cmp::Ordering;
use std::fmt::Display;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use crate::duration::ConfigDuration;
use crate::error::Violation;

/// Process facts validation depends on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ctx {
    /// `FORT_DEV=1`: development relaxations (ENF-002) are accepted.
    pub dev: bool,
}

/// Collects [`Violation`]s.
#[derive(Debug, Default)]
pub struct Checker {
    out: Vec<Violation>,
    /// Facts from the environment.
    pub ctx: Ctx,
}

impl Checker {
    /// A checker for `ctx`.
    pub fn new(ctx: Ctx) -> Self {
        Self {
            out: Vec::new(),
            ctx,
        }
    }

    /// Records a violation of `key`.
    pub fn fail(&mut self, key: &str, reason: impl Into<String>) {
        self.out.push(Violation {
            key: key.to_owned(),
            reason: reason.into(),
        });
    }

    /// Records a violation unless `ok`.
    pub fn require(&mut self, ok: bool, key: &str, reason: impl Into<String>) {
        if !ok {
            self.fail(key, reason);
        }
    }

    /// `min ..= max` for any ordered value.
    /// Written as `contains` so that a NaN is out of every range.
    pub fn range<T: PartialOrd + Display + Copy>(&mut self, key: &str, v: T, min: T, max: T) {
        if !(min..=max).contains(&v) {
            self.fail(key, format!("{v} is outside {min}..={max}"));
        }
    }

    /// `v >= min`.
    pub fn at_least<T: PartialOrd + Display + Copy>(&mut self, key: &str, v: T, min: T) {
        if !matches!(
            v.partial_cmp(&min),
            Some(Ordering::Greater | Ordering::Equal)
        ) {
            self.fail(key, format!("{v} is below the minimum {min}"));
        }
    }

    /// `v <= max`.
    pub fn at_most<T: PartialOrd + Display + Copy>(&mut self, key: &str, v: T, max: T) {
        if !matches!(v.partial_cmp(&max), Some(Ordering::Less | Ordering::Equal)) {
            self.fail(key, format!("{v} is above the maximum {max}"));
        }
    }

    /// A duration in `min ..= max`.
    pub fn dur(&mut self, key: &str, v: ConfigDuration, min: ConfigDuration, max: ConfigDuration) {
        self.range(key, v, min, max);
    }

    /// A non-empty string.
    pub fn non_empty(&mut self, key: &str, v: &str) {
        self.require(!v.trim().is_empty(), key, "must not be empty");
    }

    /// An absolute path.
    pub fn absolute(&mut self, key: &str, p: &Path) {
        self.require(p.is_absolute(), key, "must be an absolute path");
    }

    /// A positive value: a zero timeout or limit is never meant.
    pub fn positive<T: PartialOrd + Display + Copy + Default>(&mut self, key: &str, v: T) {
        if v.partial_cmp(&T::default()) != Some(Ordering::Greater) {
            self.fail(key, format!("{v} must be greater than zero"));
        }
    }

    /// A finite float in `min ..= max`.
    pub fn finite(&mut self, key: &str, v: f64, min: f64, max: f64) {
        if v.is_finite() {
            self.range(key, v, min, max);
        } else {
            self.fail(key, format!("{v} is not a finite number"));
        }
    }

    /// A loopback socket address (ARC-007). IPv4-mapped addresses count as their IPv4 form.
    pub fn loopback(&mut self, key: &str, a: SocketAddr) {
        self.require(
            a.ip().to_canonical().is_loopback(),
            key,
            format!("{a} must be a loopback address (ARC-007)"),
        );
    }

    /// One unicast address: never `0.0.0.0` / `::` (also IPv4-mapped, `::ffff:0.0.0.0`),
    /// multicast or broadcast (ARC-007).
    pub fn specified(&mut self, key: &str, ip: IpAddr) {
        let ip = ip.to_canonical();
        let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
        self.require(
            !ip.is_unspecified() && !ip.is_multicast() && !broadcast,
            key,
            format!("{ip} is not a single unicast address (ARC-007)"),
        );
    }

    /// The violations, sorted by key.
    pub fn finish(mut self) -> Vec<Violation> {
        self.out.sort();
        self.out
    }
}

//! Retry delays (design/06 §3.7): `min(max, initial × 2^(failures − 1)) × (1 ± jitter)`.

use std::time::Duration;

use crate::config::ReconcilerConfig;

/// The backoff curve.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Backoff {
    /// First delay.
    pub initial: Duration,
    /// Largest delay before jitter.
    pub max: Duration,
    /// Jitter fraction, `0.0..=0.5`.
    pub jitter: f64,
}

impl Backoff {
    /// `[reconciler] backoff_*`.
    pub fn from_config(c: &ReconcilerConfig) -> Self {
        Self {
            initial: c.backoff_initial.get(),
            max: c.backoff_max.get(),
            jitter: c.backoff_jitter,
        }
    }

    /// The delay after `failures` failures (at least 1), with `unit ∈ [0, 1)` picking the point
    /// in the jitter band (`0.5` = no jitter).
    pub fn delay(&self, failures: u32, unit: f64) -> Duration {
        let shift = failures.saturating_sub(1).min(31);
        let base = self
            .initial
            .checked_mul(1_u32 << shift)
            .unwrap_or(self.max)
            .min(self.max);
        let jitter = self.jitter.clamp(0.0, 0.5);
        let factor = 1.0 + jitter * (unit.clamp(0.0, 1.0) * 2.0 - 1.0);
        base.mul_f64(factor.max(0.0))
    }
}

/// Where the jitter comes from: tests pass a fixed value.
pub trait JitterSource: Send + Sync {
    /// A value in `[0, 1)`.
    fn unit(&self) -> f64;
}

/// Jitter from the standard library's randomly seeded hasher (no new dependency).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemJitter;

impl JitterSource for SystemJitter {
    fn unit(&self) -> f64 {
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
        );
        let bits = h.finish() >> 11;
        #[allow(
            clippy::cast_precision_loss,
            reason = "53 bits fit an f64 mantissa exactly"
        )]
        let unit = bits as f64 / (1_u64 << 53) as f64;
        unit
    }
}

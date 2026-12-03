//! Exponential backoff with full jitter, for retries against S3, the TSA
//! and OTLP collectors.

use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

/// Delays `base · 2^attempt`, capped at `max`, then drawn uniformly from
/// `[cap/2, cap]` so that replicas retrying together spread out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff {
    /// Delay before the first retry (before jitter).
    pub base: Duration,
    /// Largest delay.
    pub max: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            base: Duration::from_secs(1),
            max: Duration::from_secs(300),
        }
    }
}

impl Backoff {
    /// The delay after `attempt` failures (1 for the first failure).
    #[must_use]
    pub fn delay(&self, attempt: u32) -> Duration {
        let exp = attempt.saturating_sub(1).min(30);
        let cap = self.base.saturating_mul(1u32 << exp).min(self.max);
        let mut b = [0u8; 4];
        let r = if SystemRandom::new().fill(&mut b).is_ok() {
            u32::from_le_bytes(b)
        } else {
            u32::MAX
        };
        let half = cap / 2;
        half + cap
            .saturating_sub(half)
            .mul_f64(f64::from(r) / f64::from(u32::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_and_is_capped() {
        let b = Backoff {
            base: Duration::from_secs(2),
            max: Duration::from_secs(60),
        };
        for attempt in 1..40 {
            let d = b.delay(attempt);
            let cap = Duration::from_secs(2 * 2u64.pow(attempt.min(31) - 1)).min(b.max);
            assert!(d <= cap && d >= cap / 2, "{attempt}: {d:?}");
        }
    }
}

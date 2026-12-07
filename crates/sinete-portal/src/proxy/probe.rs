//! Shared state for the "does the portal ask for a client certificate"
//! probe.
//!
//! The probe is a TLS handshake that reaches the portal before anything of
//! the request is recorded. It carries no request data, but it is still
//! traffic to the portal, so two limits apply:
//!
//! - the answer is cached per (application id, host) for [`ASKS_TTL`], so
//!   one handshake serves many tunnels;
//! - each device may have a few probes in flight and a bounded number per
//!   minute; past that the request is refused with `429`.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long a probe's answer is trusted.
pub(super) const ASKS_TTL: Duration = Duration::from_secs(600);
/// Probes a device may have in flight at once.
pub(super) const MAX_CONCURRENT_PER_DEVICE: usize = 4;
/// Probes a device may start in any one minute.
pub(super) const MAX_PER_MINUTE_PER_DEVICE: usize = 30;
/// Entries kept before expired ones are swept out.
const SWEEP_AT: usize = 1024;

const MINUTE: Duration = Duration::from_secs(60);

#[derive(Default)]
struct DeviceProbes {
    in_flight: usize,
    started: VecDeque<Instant>,
}

#[derive(Default)]
struct Inner {
    asks: HashMap<(String, String), (bool, Instant)>,
    devices: HashMap<String, DeviceProbes>,
}

/// The probe cache and the per-device probe limits.
pub(super) struct ProbeGate {
    ttl: Duration,
    max_concurrent: usize,
    max_per_minute: usize,
    inner: std::sync::Mutex<Inner>,
}

/// A probe slot; released when dropped.
pub(super) struct ProbePermit {
    gate: Arc<ProbeGate>,
    device: String,
}

impl Drop for ProbePermit {
    fn drop(&mut self) {
        let Some(mut inner) = self.gate.lock() else {
            return;
        };
        if let Some(d) = inner.devices.get_mut(&self.device) {
            d.in_flight = d.in_flight.saturating_sub(1);
        }
    }
}

impl ProbeGate {
    /// A gate with the default limits.
    pub(super) fn new() -> Arc<Self> {
        Self::with_limits(
            ASKS_TTL,
            MAX_CONCURRENT_PER_DEVICE,
            MAX_PER_MINUTE_PER_DEVICE,
        )
    }

    /// A gate with explicit limits.
    pub(super) fn with_limits(
        ttl: Duration,
        max_concurrent: usize,
        max_per_minute: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            ttl,
            max_concurrent,
            max_per_minute,
            inner: std::sync::Mutex::new(Inner::default()),
        })
    }

    /// The state, or `None` if a holder panicked: nothing is read through
    /// a poisoned mutex, so a lookup misses and a probe is refused.
    fn lock(&self) -> Option<std::sync::MutexGuard<'_, Inner>> {
        self.inner.lock().ok()
    }

    /// The cached answer for `app` at `host`, if still fresh.
    pub(super) fn cached(&self, app: &str, host: &str) -> Option<bool> {
        self.cached_at(app, host, Instant::now())
    }

    fn cached_at(&self, app: &str, host: &str, now: Instant) -> Option<bool> {
        let inner = self.lock()?;
        let (asks, at) = inner.asks.get(&(app.to_owned(), host.to_owned()))?;
        (now.saturating_duration_since(*at) < self.ttl).then_some(*asks)
    }

    /// Remembers that the portal at `host` asks, or does not ask.
    pub(super) fn remember(&self, app: &str, host: &str, asks: bool) {
        self.remember_at(app, host, asks, Instant::now());
    }

    fn remember_at(&self, app: &str, host: &str, asks: bool, now: Instant) {
        let Some(mut inner) = self.lock() else {
            return;
        };
        if inner.asks.len() >= SWEEP_AT {
            let ttl = self.ttl;
            inner
                .asks
                .retain(|_, (_, at)| now.saturating_duration_since(*at) < ttl);
        }
        if inner.asks.len() >= SWEEP_AT {
            // Still full of fresh entries: keep the table bounded.
            return;
        }
        inner
            .asks
            .insert((app.to_owned(), host.to_owned()), (asks, now));
    }

    /// Takes a probe slot for `device`, or `None` past a limit.
    pub(super) fn acquire(self: &Arc<Self>, device: &str) -> Option<ProbePermit> {
        self.acquire_at(device, Instant::now())
    }

    fn acquire_at(self: &Arc<Self>, device: &str, now: Instant) -> Option<ProbePermit> {
        let mut inner = self.lock()?;
        if inner.devices.len() >= SWEEP_AT {
            inner.devices.retain(|_, d| {
                while d
                    .started
                    .front()
                    .is_some_and(|t| now.saturating_duration_since(*t) >= MINUTE)
                {
                    d.started.pop_front();
                }
                d.in_flight > 0 || !d.started.is_empty()
            });
        }
        let d = inner.devices.entry(device.to_owned()).or_default();
        while d
            .started
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= MINUTE)
        {
            d.started.pop_front();
        }
        if d.in_flight >= self.max_concurrent || d.started.len() >= self.max_per_minute {
            return None;
        }
        d.in_flight += 1;
        d.started.push_back(now);
        drop(inner);
        Some(ProbePermit {
            gate: Arc::clone(self),
            device: device.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_answer_is_served_from_the_cache_until_it_expires() {
        let gate = ProbeGate::with_limits(Duration::from_secs(10), 4, 30);
        let t0 = Instant::now();
        assert_eq!(gate.cached_at("br/a", "h.test", t0), None);
        gate.remember_at("br/a", "h.test", false, t0);
        assert_eq!(
            gate.cached_at("br/a", "h.test", t0 + Duration::from_secs(9)),
            Some(false)
        );
        // Keyed by application and host.
        assert_eq!(gate.cached_at("br/b", "h.test", t0), None);
        assert_eq!(gate.cached_at("br/a", "other.test", t0), None);
        assert_eq!(
            gate.cached_at("br/a", "h.test", t0 + Duration::from_secs(10)),
            None
        );
    }

    #[test]
    fn concurrent_probes_per_device_are_capped_and_released() {
        let gate = ProbeGate::with_limits(ASKS_TTL, 2, 100);
        let t0 = Instant::now();
        let a = gate.acquire_at("dev-1", t0).unwrap();
        let _b = gate.acquire_at("dev-1", t0).unwrap();
        assert!(gate.acquire_at("dev-1", t0).is_none());
        // Another device is not affected.
        assert!(gate.acquire_at("dev-2", t0).is_some());
        drop(a);
        assert!(gate.acquire_at("dev-1", t0).is_some());
    }

    #[test]
    fn probes_per_minute_per_device_are_capped() {
        let gate = ProbeGate::with_limits(ASKS_TTL, 100, 3);
        let t0 = Instant::now();
        for _ in 0..3 {
            drop(gate.acquire_at("dev-1", t0).unwrap());
        }
        assert!(
            gate.acquire_at("dev-1", t0 + Duration::from_secs(59))
                .is_none()
        );
        assert!(gate.acquire_at("dev-2", t0).is_some());
        assert!(
            gate.acquire_at("dev-1", t0 + Duration::from_secs(60))
                .is_some()
        );
    }
}

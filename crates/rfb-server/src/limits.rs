//! Pre-authentication connection caps, handshake timeouts, per-source authentication
//! rate-limiting, and atomic RAII viewer slot guards for [`crate::RfbServer`].

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::input::InputInjector;

/// Normalized remote source key used for per-source pending-handshake caps and auth throttling.
///
/// - IPv4 addresses and IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) map to [`Self::Ipv4`].
/// - Native IPv6 addresses are grouped by their `/64` prefix ([`Self::Ipv6Prefix64`]).
/// - Relayed streams with no TCP peer address (`accept_relayed_stream`) share [`Self::Relayed`]
///   so relayed connections stay subject to pending-handshake limits and password-guessing limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientKey {
    /// IPv4 address (including IPv4-mapped IPv6 `::ffff:0:0/96`).
    Ipv4(Ipv4Addr),
    /// Top 64 bits of a native IPv6 address (`/64` subnet prefix).
    Ipv6Prefix64(u64),
    /// Relayed stream with no TCP peer address.
    Relayed,
}

impl ClientKey {
    /// Normalizes an optional TCP peer socket address into a [`ClientKey`].
    #[must_use]
    pub fn from_peer(peer_addr: Option<SocketAddr>) -> Self {
        match peer_addr.map(|addr| addr.ip()) {
            None => Self::Relayed,
            Some(IpAddr::V4(v4)) => Self::Ipv4(v4),
            Some(IpAddr::V6(v6)) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    Self::Ipv4(v4)
                } else {
                    let segs = v6.segments();
                    let prefix = (u64::from(segs[0]) << 48)
                        | (u64::from(segs[1]) << 32)
                        | (u64::from(segs[2]) << 16)
                        | u64::from(segs[3]);
                    Self::Ipv6Prefix64(prefix)
                }
            }
        }
    }
}

/// Timeouts applied to the pre-authentication RFB handshake (excluding host approval).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeTimeouts {
    /// Maximum time allowed for the initial RFB version banner exchange.
    pub banner: Duration,
    /// Maximum total time allowed from accept until authentication finishes (TLS included).
    pub handshake: Duration,
}

impl Default for HandshakeTimeouts {
    fn default() -> Self {
        Self {
            banner: Duration::from_secs(10),
            handshake: Duration::from_secs(120),
        }
    }
}

#[derive(Debug, Default)]
struct PendingCounts {
    total: usize,
    per_key: HashMap<ClientKey, usize>,
}

/// Caps simultaneous unauthenticated connections globally and per [`ClientKey`].
#[derive(Debug)]
pub struct PendingHandshakeLimiter {
    max_total: usize,
    max_per_key: usize,
    counts: Mutex<PendingCounts>,
}

impl PendingHandshakeLimiter {
    /// Creates a new limiter capping total and per-source pending handshakes.
    #[must_use]
    pub fn new(max_total: usize, max_per_key: usize) -> Self {
        Self {
            max_total,
            max_per_key,
            counts: Mutex::default(),
        }
    }

    /// Tries to reserve one pending-handshake slot for `key`.
    ///
    /// Returns `None` immediately when either the global cap or the per-source cap is reached.
    #[must_use]
    pub fn try_acquire(self: &Arc<Self>, key: ClientKey) -> Option<PendingHandshakeGuard> {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let key_count = counts.per_key.get(&key).copied().unwrap_or(0);
        if counts.total >= self.max_total || key_count >= self.max_per_key {
            return None;
        }
        counts.total += 1;
        *counts.per_key.entry(key).or_insert(0) += 1;
        Some(PendingHandshakeGuard {
            limiter: Arc::clone(self),
            key,
        })
    }

    /// Returns the number of currently active pending handshakes (for diagnostics/tests).
    #[must_use]
    pub fn active_total(&self) -> usize {
        self.counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total
    }
}

/// RAII guard holding one pending-handshake slot until authentication finishes or the task exits.
#[derive(Debug)]
pub struct PendingHandshakeGuard {
    limiter: Arc<PendingHandshakeLimiter>,
    key: ClientKey,
}

impl Drop for PendingHandshakeGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        counts.total = counts.total.saturating_sub(1);
        if let Some(entry) = counts.per_key.get_mut(&self.key) {
            *entry = entry.saturating_sub(1);
            if *entry == 0 {
                counts.per_key.remove(&self.key);
            }
        }
    }
}

/// Configuration for per-source authentication failure rate-limiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthRateLimiterConfig {
    /// Consecutive failed authentications before temporary blocking starts.
    pub failure_threshold: u32,
    /// Initial block duration upon reaching `failure_threshold`.
    pub block_base: Duration,
    /// Upper bound for exponential block duration doubling.
    pub block_max: Duration,
    /// Maximum number of source buckets retained in memory.
    pub max_entries: usize,
}

impl Default for AuthRateLimiterConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            block_base: Duration::from_secs(10),
            block_max: Duration::from_secs(300),
            max_entries: 4096,
        }
    }
}

/// Outcome of an atomic rate-limited credential check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthCheckOutcome<T> {
    /// Credentials succeeded; the source's failure counter has been reset.
    Allowed(T),
    /// Credentials failed and the failure was recorded.
    Failed {
        /// Whether this failure caused the source to become blocked.
        now_blocked: bool,
    },
    /// The source was already blocked; credentials were not evaluated.
    Blocked,
}

#[derive(Debug, Clone, Copy)]
struct FailureEntry {
    consecutive_failures: u32,
    blocked_until: Option<Instant>,
    last_seen: Instant,
}

impl FailureEntry {
    fn is_blocked_at(&self, now: Instant) -> bool {
        self.blocked_until.is_some_and(|until| now < until)
    }
}

/// TigerVNC-style per-source authentication failure limiter with bounded memory.
#[derive(Debug)]
pub struct AuthRateLimiter {
    config: AuthRateLimiterConfig,
    entries: Mutex<HashMap<ClientKey, FailureEntry>>,
}

impl AuthRateLimiter {
    /// Creates a new authentication rate-limiter with `config`.
    #[must_use]
    pub fn new(config: AuthRateLimiterConfig) -> Self {
        Self {
            config,
            entries: Mutex::default(),
        }
    }

    /// Returns `true` if `key` is currently inside a temporary block window.
    #[must_use]
    pub fn is_blocked(&self, key: ClientKey) -> bool {
        self.is_blocked_at(key, Instant::now())
    }

    /// Returns `true` if `key` is blocked at `now`.
    #[must_use]
    pub fn is_blocked_at(&self, key: ClientKey, now: Instant) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .get(&key)
            .is_some_and(|entry| entry.is_blocked_at(now))
    }

    /// Atomically checks whether `key` is blocked, runs `verify` if allowed, and either resets
    /// `key` on success or records a failure (engaging exponential backoff at the threshold).
    ///
    /// Holding the lock across check + verify + record ensures parallel connections from the
    /// same source cannot bypass the failure threshold via races.
    pub fn check_and_record<T>(
        &self,
        key: ClientKey,
        verify: impl FnOnce() -> Option<T>,
    ) -> AuthCheckOutcome<T> {
        self.check_and_record_at(key, Instant::now(), verify)
    }

    /// Deterministic time-injectable variant of [`Self::check_and_record`] for tests.
    pub fn check_and_record_at<T>(
        &self,
        key: ClientKey,
        now: Instant,
        verify: impl FnOnce() -> Option<T>,
    ) -> AuthCheckOutcome<T> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries
            .get(&key)
            .is_some_and(|entry| entry.is_blocked_at(now))
        {
            return AuthCheckOutcome::Blocked;
        }

        if let Some(principal) = verify() {
            entries.remove(&key);
            return AuthCheckOutcome::Allowed(principal);
        }

        let threshold = self.config.failure_threshold.max(1);
        let max_entries = self.config.max_entries.max(1);

        if !entries.contains_key(&key) && entries.len() >= max_entries {
            let idle_ttl = self
                .config
                .block_max
                .saturating_mul(2)
                .max(Duration::from_secs(60));
            prune_or_evict(&mut entries, now, idle_ttl);
        }

        let entry = entries.entry(key).or_insert(FailureEntry {
            consecutive_failures: 0,
            blocked_until: None,
            last_seen: now,
        });
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_seen = now;

        let now_blocked = if entry.consecutive_failures >= threshold {
            let extra = entry.consecutive_failures - threshold;
            let shift = extra.min(20);
            let factor = 1u32 << shift;
            let block_dur = self
                .config
                .block_base
                .saturating_mul(factor)
                .min(self.config.block_max);
            entry.blocked_until = now.checked_add(block_dur);
            !block_dur.is_zero()
        } else {
            false
        };

        AuthCheckOutcome::Failed { now_blocked }
    }

    /// Number of tracked client buckets currently stored in memory.
    #[must_use]
    pub fn tracked_entries(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

fn prune_or_evict(
    entries: &mut HashMap<ClientKey, FailureEntry>,
    now: Instant,
    idle_ttl: Duration,
) {
    // 1. Remove stale unblocked entries first.
    entries.retain(|_, e| {
        e.is_blocked_at(now) || now.saturating_duration_since(e.last_seen) < idle_ttl
    });

    // 2. Evict the weakest unblocked entry (lowest failure count, then oldest last_seen) so
    //    single-failure traffic cannot flush an actively blocked address. If every entry is
    //    blocked, give up the block closest to expiring: leaving the newcomer untracked would
    //    let it guess without limit.
    let victim = entries
        .iter()
        .filter(|(_, e)| !e.is_blocked_at(now))
        .min_by_key(|(_, e)| (e.consecutive_failures, e.last_seen))
        .or_else(|| entries.iter().min_by_key(|(_, e)| e.blocked_until))
        .map(|(&key, _)| key);
    if let Some(key) = victim {
        entries.remove(&key);
    }
}

/// Atomically reserves one active viewer slot up to `max_viewers` and releases it on `Drop`
/// (including on panic or cancellation), releasing all remote input keys when the last viewer exits.
pub struct ViewerGuard {
    active_viewers: Arc<AtomicUsize>,
    injector: Arc<Mutex<Box<dyn InputInjector>>>,
}

impl std::fmt::Debug for ViewerGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ViewerGuard")
            .field(
                "active_viewers",
                &self.active_viewers.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl ViewerGuard {
    /// Atomically increments `active_viewers` iff it is currently below `max_viewers`.
    #[must_use]
    pub fn try_acquire(
        active_viewers: &Arc<AtomicUsize>,
        max_viewers: usize,
        injector: &Arc<Mutex<Box<dyn InputInjector>>>,
    ) -> Option<Self> {
        let mut current = active_viewers.load(Ordering::SeqCst);
        loop {
            if current >= max_viewers {
                return None;
            }
            match active_viewers.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Some(Self {
                        active_viewers: Arc::clone(active_viewers),
                        injector: Arc::clone(injector),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for ViewerGuard {
    fn drop(&mut self) {
        let remaining = self
            .active_viewers
            .fetch_sub(1, Ordering::SeqCst)
            .saturating_sub(1);
        if remaining == 0
            && let Ok(mut injector) = self.injector.lock()
        {
            injector.release_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv6Addr, SocketAddrV4, SocketAddrV6};

    use super::*;
    use crate::input::NoopInputInjector;

    #[test]
    fn client_key_normalizes_ipv4_mapped_ipv6_and_groups_ipv6_by_slash_64() {
        let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), 40000));
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(203, 0, 113, 5).to_ipv6_mapped(),
            40001,
            0,
            0,
        ));
        assert_eq!(
            ClientKey::from_peer(Some(v4)),
            ClientKey::from_peer(Some(mapped))
        );
        assert_eq!(
            ClientKey::from_peer(Some(mapped)),
            ClientKey::Ipv4(Ipv4Addr::new(203, 0, 113, 5))
        );

        let v6_a = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0x0db8, 0x1234, 0x5678, 0, 0, 0, 1),
            50000,
            0,
            0,
        ));
        let v6_b = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0x0db8, 0x1234, 0x5678, 0xffff, 0xabcd, 1, 2),
            50001,
            0,
            0,
        ));
        let v6_other = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0x0db8, 0x1234, 0x5679, 0, 0, 0, 1),
            50002,
            0,
            0,
        ));
        assert_eq!(
            ClientKey::from_peer(Some(v6_a)),
            ClientKey::from_peer(Some(v6_b))
        );
        assert_ne!(
            ClientKey::from_peer(Some(v6_a)),
            ClientKey::from_peer(Some(v6_other))
        );
        assert_eq!(ClientKey::from_peer(None), ClientKey::Relayed);
    }

    #[test]
    fn pending_handshake_limiter_enforces_caps_and_releases_on_drop_and_panic()
    -> Result<(), &'static str> {
        let limiter = Arc::new(PendingHandshakeLimiter::new(3, 2));
        let ip1 = ClientKey::Ipv4(Ipv4Addr::new(192, 0, 2, 1));
        let ip2 = ClientKey::Ipv4(Ipv4Addr::new(192, 0, 2, 2));

        let g1 = limiter.try_acquire(ip1).ok_or("slot 1 for ip1")?;
        let g2 = limiter.try_acquire(ip1).ok_or("slot 2 for ip1")?;
        assert!(limiter.try_acquire(ip1).is_none(), "per-IP cap hit");

        let g3 = limiter.try_acquire(ip2).ok_or("slot 1 for ip2")?;
        assert!(limiter.try_acquire(ip2).is_none(), "global cap hit");
        assert_eq!(limiter.active_total(), 3);

        // Dropping releases slot cleanly.
        drop(g1);
        assert_eq!(limiter.active_total(), 2);
        let g4 = limiter.try_acquire(ip1).ok_or("slot freed after drop")?;

        // Unwinding on panic also releases the guard.
        let limiter_clone = Arc::clone(&limiter);
        let panic_res = std::panic::catch_unwind(move || {
            let _held = g4;
            let _ = limiter_clone.active_total();
            panic!("simulated task panic");
        });
        assert!(panic_res.is_err());
        assert_eq!(limiter.active_total(), 2);
        drop(g2);
        drop(g3);
        assert_eq!(limiter.active_total(), 0);
        Ok(())
    }

    #[test]
    fn auth_rate_limiter_doubles_backoff_resets_on_success_and_resists_eviction_flood() {
        let limiter = AuthRateLimiter::new(AuthRateLimiterConfig {
            failure_threshold: 5,
            block_base: Duration::from_secs(10),
            block_max: Duration::from_secs(35),
            max_entries: 8,
        });
        let attacker = ClientKey::Ipv4(Ipv4Addr::new(198, 51, 100, 9));
        let t0 = Instant::now();

        for i in 1..=4 {
            assert_eq!(
                limiter.check_and_record_at::<()>(attacker, t0, || None),
                AuthCheckOutcome::Failed { now_blocked: false },
                "attempt {i} should not block yet"
            );
        }
        // 5th consecutive failure engages 10s block.
        assert_eq!(
            limiter.check_and_record_at::<()>(attacker, t0, || None),
            AuthCheckOutcome::Failed { now_blocked: true }
        );
        assert!(limiter.is_blocked_at(attacker, t0 + Duration::from_secs(9)));
        // Even a correct password is rejected while blocked.
        assert_eq!(
            limiter.check_and_record_at(attacker, t0 + Duration::from_secs(9), || Some("ok")),
            AuthCheckOutcome::Blocked
        );

        // Flooding 100 other IPs with 1 failure each must keep memory bounded AND not evict attacker!
        for oct in 1..=100u8 {
            let decoy = ClientKey::Ipv4(Ipv4Addr::new(10, 0, 0, oct));
            let _ = limiter.check_and_record_at::<()>(decoy, t0 + Duration::from_secs(1), || None);
        }
        assert!(limiter.tracked_entries() <= 8);
        assert!(
            limiter.is_blocked_at(attacker, t0 + Duration::from_secs(9)),
            "attacker's active block must survive cheap eviction flood"
        );

        // After 10s block expires, 6th failure blocks for 20s.
        let t1 = t0 + Duration::from_secs(10);
        assert!(!limiter.is_blocked_at(attacker, t1));
        assert_eq!(
            limiter.check_and_record_at::<()>(attacker, t1, || None),
            AuthCheckOutcome::Failed { now_blocked: true }
        );
        assert!(limiter.is_blocked_at(attacker, t1 + Duration::from_secs(19)));
        assert!(!limiter.is_blocked_at(attacker, t1 + Duration::from_secs(20)));

        // 7th failure would double to 40s, capped at 35s.
        let t2 = t1 + Duration::from_secs(20);
        assert_eq!(
            limiter.check_and_record_at::<()>(attacker, t2, || None),
            AuthCheckOutcome::Failed { now_blocked: true }
        );
        assert!(limiter.is_blocked_at(attacker, t2 + Duration::from_secs(34)));
        assert!(!limiter.is_blocked_at(attacker, t2 + Duration::from_secs(35)));

        // Success after block expires resets the counter completely.
        let t3 = t2 + Duration::from_secs(35);
        assert_eq!(
            limiter.check_and_record_at(attacker, t3, || Some("ok")),
            AuthCheckOutcome::Allowed("ok")
        );
        // Must take another 5 failures to block again.
        for _ in 0..4 {
            assert_eq!(
                limiter.check_and_record_at::<()>(attacker, t3, || None),
                AuthCheckOutcome::Failed { now_blocked: false }
            );
        }
    }

    #[test]
    fn newcomer_is_still_limited_when_every_tracked_address_is_blocked() {
        let limiter = AuthRateLimiter::new(AuthRateLimiterConfig {
            failure_threshold: 3,
            block_base: Duration::from_secs(10),
            block_max: Duration::from_secs(10),
            max_entries: 4,
        });
        let start = Instant::now();
        for oct in 1..=4u8 {
            let key = ClientKey::Ipv4(Ipv4Addr::new(10, 0, 0, oct));
            let at = start + Duration::from_secs(u64::from(oct));
            for _ in 0..3 {
                let _ = limiter.check_and_record_at::<()>(key, at, || None);
            }
            assert!(limiter.is_blocked_at(key, at));
        }

        let newcomer = ClientKey::Ipv4(Ipv4Addr::new(198, 51, 100, 9));
        let now = start + Duration::from_secs(5);
        for _ in 0..3 {
            let _ = limiter.check_and_record_at::<()>(newcomer, now, || None);
        }
        assert!(limiter.is_blocked_at(newcomer, now));
        assert_eq!(limiter.tracked_entries(), 4);
        // Only the block closest to expiring was given up.
        for oct in 2..=4u8 {
            assert!(limiter.is_blocked_at(ClientKey::Ipv4(Ipv4Addr::new(10, 0, 0, oct)), now));
        }
    }

    #[test]
    fn viewer_guard_enforces_max_viewers_atomically_and_releases_on_drop()
    -> Result<(), &'static str> {
        let active = Arc::new(AtomicUsize::new(0));
        let injector: Arc<Mutex<Box<dyn InputInjector>>> =
            Arc::new(Mutex::new(Box::new(NoopInputInjector)));

        let g1 = ViewerGuard::try_acquire(&active, 2, &injector).ok_or("viewer 1")?;
        let g2 = ViewerGuard::try_acquire(&active, 2, &injector).ok_or("viewer 2")?;
        assert!(ViewerGuard::try_acquire(&active, 2, &injector).is_none());
        assert_eq!(active.load(Ordering::SeqCst), 2);
        drop(g1);
        assert_eq!(active.load(Ordering::SeqCst), 1);
        let g3 = ViewerGuard::try_acquire(&active, 2, &injector).ok_or("viewer 3")?;
        drop(g2);
        drop(g3);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        Ok(())
    }
}

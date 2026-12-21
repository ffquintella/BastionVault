//! The per-grant PIN failure budget (features/third-party-sharing.md, "PIN
//! protection"): five consecutive failures start an exponential delay (30 s,
//! doubling, capped at 15 min), the tenth failure in total locks the grant for
//! good. A correct PIN ends the run of consecutive failures; it never gives
//! the total back.

// A pure state machine. Persisting it, and counting a failure *before* the
// PIN is compared, are `app.rs` and `store.rs`.

use serde::{Deserialize, Serialize};

/// Consecutive failures after which every further attempt waits.
pub const DELAY_AFTER: u32 = 5;
/// Total failures that lock the grant. The vault keeps the same budget
/// (`MAX_FAILURES`), shared with claim-code failures.
pub const LOCK_AFTER: u32 = bv_engine_third_party::model::MAX_FAILURES;
pub const BASE_DELAY_SECS: u64 = 30;
pub const MAX_DELAY_SECS: u64 = 15 * 60;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockoutState {
    pub total_failures: u32,
    pub consecutive_failures: u32,
    /// Unix seconds before which no attempt is taken; 0 when none is pending.
    pub next_attempt_at: i64,
}

/// What an attempt may do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Open,
    /// Come back in this many seconds.
    Wait(u64),
    Locked,
}

/// The delay that follows the `consecutive`-th consecutive failure.
pub fn delay_after(consecutive: u32) -> u64 {
    if consecutive < DELAY_AFTER {
        return 0;
    }
    let doublings = consecutive - DELAY_AFTER;
    // 30 << 5 already passes the cap; stop shifting before it overflows.
    if doublings >= 6 {
        return MAX_DELAY_SECS;
    }
    (BASE_DELAY_SECS << doublings).min(MAX_DELAY_SECS)
}

impl LockoutState {
    pub fn is_locked(&self) -> bool {
        self.total_failures >= LOCK_AFTER
    }

    pub fn failures_left(&self) -> u32 {
        LOCK_AFTER.saturating_sub(self.total_failures)
    }

    pub fn gate(&self, now: i64) -> Gate {
        if self.is_locked() {
            Gate::Locked
        } else if now < self.next_attempt_at {
            Gate::Wait(self.next_attempt_at.saturating_sub(now).unsigned_abs())
        } else {
            Gate::Open
        }
    }

    /// One counted failure at `now`.
    pub fn record_failure(&mut self, now: i64) {
        self.total_failures = self.total_failures.saturating_add(1);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let delay = delay_after(self.consecutive_failures);
        self.next_attempt_at = if delay == 0 { 0 } else { now.saturating_add(delay as i64) };
    }

    /// The state after a correct PIN, given the state before the attempt was
    /// provisionally counted: the run ends, the total stays.
    pub fn after_success(before: &LockoutState) -> LockoutState {
        LockoutState { total_failures: before.total_failures, consecutive_failures: 0, next_attempt_at: 0 }
    }

    /// The vault's count is authoritative: a viewer whose disk was wiped or
    /// rolled back takes the higher number back as soon as the vault answers.
    pub fn adopt_vault_count(&mut self, vault_failures: u32) {
        self.total_failures = self.total_failures.max(vault_failures);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_900_000_000;

    #[test]
    fn four_failures_cost_nothing_the_fifth_starts_the_delay() {
        let mut s = LockoutState::default();
        for i in 1..=4 {
            s.record_failure(T0);
            assert_eq!(s.gate(T0), Gate::Open, "failure {i}");
        }
        s.record_failure(T0);
        assert_eq!(s.gate(T0), Gate::Wait(30));
        assert_eq!(s.gate(T0 + 29), Gate::Wait(1));
        assert_eq!(s.gate(T0 + 30), Gate::Open);
    }

    #[test]
    fn the_delay_doubles_and_is_capped_at_fifteen_minutes() {
        let expected = [(5, 30), (6, 60), (7, 120), (8, 240), (9, 480), (10, 900), (11, 900), (40, 900)];
        for (consecutive, secs) in expected {
            assert_eq!(delay_after(consecutive), secs, "after {consecutive}");
        }
        assert_eq!(delay_after(u32::MAX), MAX_DELAY_SECS);
        assert_eq!(delay_after(0), 0);
    }

    #[test]
    fn the_tenth_failure_in_total_locks_even_with_successes_between() {
        let mut s = LockoutState::default();
        let mut now = T0;
        for _ in 0..3 {
            for _ in 0..3 {
                s.record_failure(now);
            }
            s = LockoutState::after_success(&s);
            now += 1;
        }
        assert_eq!(s.total_failures, 9);
        assert_eq!(s.consecutive_failures, 0);
        assert_eq!(s.gate(now), Gate::Open);
        s.record_failure(now);
        assert!(s.is_locked());
        assert_eq!(s.gate(now + 1_000_000), Gate::Locked);
        assert_eq!(s.failures_left(), 0);
    }

    #[test]
    fn a_success_ends_the_run_but_keeps_the_total() {
        let mut s = LockoutState::default();
        for _ in 0..5 {
            s.record_failure(T0);
        }
        let before = s;
        s.record_failure(T0 + 30);
        let after = LockoutState::after_success(&before);
        assert_eq!(after, LockoutState { total_failures: 5, consecutive_failures: 0, next_attempt_at: 0 });
    }

    #[test]
    fn the_vault_count_only_ever_raises_the_total() {
        let mut s = LockoutState { total_failures: 4, consecutive_failures: 1, next_attempt_at: 0 };
        s.adopt_vault_count(2);
        assert_eq!(s.total_failures, 4);
        s.adopt_vault_count(10);
        assert!(s.is_locked());
    }
}

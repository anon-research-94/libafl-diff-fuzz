//! MonotonicMonitor — a libafl Monitor whose "run time" and "exec/sec" come
//! from a process-startup `Instant` rather than wall-clock `current_time()`.
//!
//! libafl's SimpleMonitor computes run time as `current_time() - start_time`,
//! where `current_time()` is `SystemTime::now()`. When the host sleeps, wall
//! clock jumps forward and the logged run time over-counts (a 2-hour run that
//! slept 3 hours logs as 5 hours). `Instant` on Linux uses CLOCK_MONOTONIC,
//! which freezes during suspend — the same clock the campaign deadline uses —
//! so deriving the displayed time from it keeps logs honest.

use std::time::{Duration, Instant};

use libafl::monitors::{ClientStats, Monitor};
use libafl_bolts::{current_time, format_duration_hms, ClientId};

/// Format executions-per-second from a raw count and a monotonic elapsed.
/// Returns 0.0 for non-positive elapsed (avoids div-by-zero on the first tick).
fn execs_per_sec(executions: u64, elapsed_secs: f64) -> f64 {
    if elapsed_secs <= 0.0 {
        0.0
    } else {
        executions as f64 / elapsed_secs
    }
}

/// A libafl Monitor that prints run time and exec/sec from a monotonic
/// `Instant` captured at construction. Drop-in for `SimpleMonitor` with a
/// print closure. Other counters (corpus, objectives, executions) are summed
/// from `client_stats` exactly as SimpleMonitor does.
pub struct MonotonicMonitor<F>
where
    F: FnMut(&str),
{
    print_fn: F,
    /// libafl requires a Duration start_time (wall-clock) for trait
    /// compatibility; we keep it but do NOT use it for display.
    start_time: Duration,
    /// Monotonic anchor used for the actual displayed run time / exec rate.
    start_instant: Instant,
    client_stats: Vec<ClientStats>,
}

impl<F> MonotonicMonitor<F>
where
    F: FnMut(&str),
{
    pub fn new(print_fn: F) -> Self {
        Self {
            print_fn,
            start_time: current_time(),
            start_instant: Instant::now(),
            client_stats: vec![],
        }
    }
}

impl<F> Monitor for MonotonicMonitor<F>
where
    F: FnMut(&str),
{
    fn client_stats_mut(&mut self) -> &mut Vec<ClientStats> {
        &mut self.client_stats
    }

    fn client_stats(&self) -> &[ClientStats] {
        &self.client_stats
    }

    fn start_time(&self) -> Duration {
        self.start_time
    }

    fn set_start_time(&mut self, time: Duration) {
        self.start_time = time;
    }

    fn display(&mut self, event_msg: &str, sender_id: ClientId) {
        let elapsed = self.start_instant.elapsed();
        let total_execs = self.total_execs();
        let rate = execs_per_sec(total_execs, elapsed.as_secs_f64());
        let fmt = format!(
            "[{} #{}] run time: {}, clients: {}, corpus: {}, objectives: {}, executions: {}, exec/sec: {:.3}",
            event_msg,
            sender_id.0,
            format_duration_hms(&elapsed),
            self.client_stats_count(),
            self.corpus_size(),
            self.objective_size(),
            total_execs,
            rate,
        );
        (self.print_fn)(&fmt);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execs_per_sec_basic() {
        assert!((execs_per_sec(100, 10.0) - 10.0).abs() < 1e-9);
    }

    #[test]
    fn execs_per_sec_zero_elapsed_is_zero() {
        assert_eq!(execs_per_sec(100, 0.0), 0.0);
        assert_eq!(execs_per_sec(0, 0.0), 0.0);
    }
}

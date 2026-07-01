//! Permanent debug-logging gate.
//!
//! Compiles into the release fuzzer but emits nothing unless the environment
//! variable `DFW_DEBUG` is set when the fuzzer starts. The env var is read
//! exactly once via `OnceLock` and cached, so the per-iteration overhead is
//! a single atomic-load `if` when debugging is off.
//!
//! Use the `dfw_dbg!` macro at call sites — same syntax as `eprintln!`:
//!
//! ```ignore
//! dfw_dbg!("iter={iter} markers_v1={v1m:?} markers_v2={v2m:?}");
//! ```
//!
//! Output goes to stderr prefixed with `[dbg]` so it's grep-friendly and
//! distinct from libafl's `[libafl]` / our `[fuzzer]` / `[divergence]` lines.

use std::sync::OnceLock;

static ENABLED: OnceLock<bool> = OnceLock::new();

/// Returns true iff `DFW_DEBUG` was set (to any non-empty value) in the
/// fuzzer's environment at startup. Cheap on repeat calls.
pub fn enabled() -> bool {
    *ENABLED.get_or_init(|| {
        std::env::var("DFW_DEBUG")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    })
}

/// `eprintln!`-style logger gated on `DFW_DEBUG`. Prepends `[dbg] `.
#[macro_export]
macro_rules! dfw_dbg {
    ($($arg:tt)*) => {{
        if $crate::debug::enabled() {
            eprintln!("[dbg] {}", format_args!($($arg)*));
        }
    }};
}

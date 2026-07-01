//! Feedback and objective for differential fuzzing.
//!
//! `PatchTagFeedback`: always returns `false` from `is_interesting` (never
//! gates corpus admission), but tags each new corpus entry with
//! `PatchReachedMeta` via `append_metadata` when either version triggered any
//! reserved patch-marker bitmap byte.  The scheduler reads this tag to
//! prioritize patch-reaching entries.
//!
//! `DivergenceObjective`: `is_interesting` returns true when the gate passes
//! AND a divergence rule fires.  Matching inputs are saved to disk via the
//! deduplicator.

// libafl_bolts::impl_serdeany! checks cfg(feature = "serdeany_autoreg") internally;
// Rust's cfg checking sees the destination crate's features, not the defining crate's.
#![allow(unexpected_cfgs)]

use crate::{
    config::CveConfig,
    dedup::DivergenceDeduplicator,
    observer::DiffObserver,
};
use dfw_common::divergence::{ConditionKind, ProcessResult};
use libafl::{
    Error, HasMetadata,
    corpus::Testcase,
    events::EventFirer,
    executors::ExitKind,
    feedbacks::Feedback,
    inputs::{BytesInput, HasMutatorBytes, UsesInput},
    observers::ObserversTuple,
    state::State,
};
use libafl_bolts::{Named, tuples::MatchName};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

// ── PatchReachedMeta ─────────────────────────────────────────────────────────

/// Marker attached to corpus entries whose input triggered PATCH_REACHED in
/// at least one program version.  Read by `PatchPriorityScheduler`.
#[derive(Debug, Serialize, Deserialize)]
pub struct PatchReachedMeta;
libafl_bolts::impl_serdeany!(PatchReachedMeta);

// ── PatchTagFeedback ──────────────────────────────────────────────────────────

/// Feedback that tags corpus entries with `PatchReachedMeta` without gating
/// corpus admission.  `is_interesting` always returns `false`; the real work
/// happens in `append_metadata`, which LibAFL calls on every feedback for
/// every admitted corpus entry regardless of short-circuiting in
/// `is_interesting`.
pub struct PatchTagFeedback {
    cfg: &'static CveConfig,
    name: Cow<'static, str>,
}

impl PatchTagFeedback {
    pub fn new(cfg: &'static CveConfig) -> Self {
        Self { cfg, name: Cow::Borrowed("patch_tag") }
    }
}

impl Named for PatchTagFeedback {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

#[allow(deprecated)] // match_name replacement API not available in libafl_bolts 0.13
impl<S> Feedback<S> for PatchTagFeedback
where
    S: State + UsesInput<Input = BytesInput>,
{
    fn is_interesting<EM, OT>(
        &mut self,
        _state: &mut S,
        _mgr: &mut EM,
        _input: &BytesInput,
        _observers: &OT,
        _exit_kind: &ExitKind,
    ) -> Result<bool, Error>
    where
        EM: EventFirer<State = S>,
        OT: ObserversTuple<S> + MatchName,
    {
        Ok(false)
    }

    fn append_metadata<EM, OT>(
        &mut self,
        _state: &mut S,
        _mgr: &mut EM,
        observers: &OT,
        testcase: &mut Testcase<BytesInput>,
    ) -> Result<(), Error>
    where
        EM: EventFirer<State = S>,
        OT: ObserversTuple<S> + MatchName,
    {
        let obs = match observers.match_name::<DiffObserver>("diff") {
            Some(o) => o,
            None => {
                eprintln!("[patch_tag] append_metadata: DiffObserver not found");
                return Ok(());
            }
        };
        if patch_reached_for(self.cfg, obs) {
            testcase.add_metadata(PatchReachedMeta);
        }
        Ok(())
    }
}

// ── patch_reached_for ────────────────────────────────────────────────────────

/// Decide whether the patch was reached for a given observer + config.
/// Reads the bitmap-byte booleans set by the executor: true iff either
/// version's reserved marker bytes combined (per `cfg.gate.mode`) to a hit.
pub fn patch_reached_for(_cfg: &CveConfig, obs: &DiffObserver) -> bool {
    obs.patch_reached_v1 || obs.patch_reached_v2
}

// ── helpers ───────────────────────────────────────────────────────────────────

fn detect_condition(
    r1: &ProcessResult,
    r2: &ProcessResult,
    output_differs: bool,
) -> Option<ConditionKind> {
    if r1.is_signaled && !r2.is_signaled {
        return Some(ConditionKind::V1SignalKilled);
    }
    if !r1.is_signaled && r2.is_signaled {
        return Some(ConditionKind::V2SignalKilled);
    }
    if r1.is_signaled && r2.is_signaled {
        return Some(ConditionKind::BothSignalKilled);
    }
    if !r1.is_signaled && !r2.is_signaled && r1.exit_code != r2.exit_code {
        return Some(ConditionKind::ExitCodesDiffer);
    }
    if output_differs {
        return Some(ConditionKind::OutputDiffers);
    }
    None
}

// ── DivergenceObjective ───────────────────────────────────────────────────────

/// Objective: fires when the input passes the gate AND a divergence rule
/// matches.  Saves the input with deduplication.
pub struct DivergenceObjective {
    cfg: &'static CveConfig,
    name: Cow<'static, str>,
}

impl DivergenceObjective {
    pub fn new(cfg: &'static CveConfig) -> Self {
        Self { cfg, name: Cow::Borrowed("divergence_objective") }
    }
}

impl Named for DivergenceObjective {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

#[allow(deprecated)] // match_name replacement API not available in libafl_bolts 0.13
impl<S> Feedback<S> for DivergenceObjective
where
    S: State + UsesInput<Input = BytesInput>,
{
    fn is_interesting<EM, OT>(
        &mut self,
        _state: &mut S,
        _mgr: &mut EM,
        input: &BytesInput,
        observers: &OT,
        _exit_kind: &ExitKind,
    ) -> Result<bool, Error>
    where
        EM: EventFirer<State = S>,
        OT: ObserversTuple<S> + MatchName,
    {
        let obs = match observers.match_name::<DiffObserver>("diff") {
            Some(o) => o,
            None => return Ok(false),
        };

        let (r1, r2) = obs.results();

        // Gate must pass. Reads bitmap-byte booleans set by the executor.
        if !patch_reached_for(self.cfg, obs) {
            dfw_dbg!(
                "objective: GATE BLOCKED (v1_reached={} v2_reached={}); v1[exit={:?} sig={:?} stdout_len={}] v2[exit={:?} sig={:?} stdout_len={}] output_differs={}",
                obs.patch_reached_v1, obs.patch_reached_v2,
                r1.exit_code, r1.is_signaled, r1.stdout.len(),
                r2.exit_code, r2.is_signaled, r2.stdout.len(),
                obs.output_differs,
            );
            return Ok(false);
        }

        let output_differs = obs.output_differs;
        let cond = match detect_condition(r1, r2, output_differs) {
            Some(c) => c,
            None => {
                dfw_dbg!(
                    "objective: gate PASSED but no condition matched: v1[exit={:?} sig={:?}] v2[exit={:?} sig={:?}] output_differs={}",
                    r1.exit_code, r1.is_signaled, r2.exit_code, r2.is_signaled, output_differs,
                );
                return Ok(false);
            }
        };

        // Find first matching divergence rule.
        let rule = self
            .cfg
            .divergence
            .rules
            .iter()
            .find(|r| r.condition == cond && r.predicates_match(r1, r2));

        let rule = match rule {
            Some(r) => r,
            None => {
                dfw_dbg!("objective: gate+condition matched ({cond:?}) but no rule predicates accepted");
                return Ok(false);
            }
        };

        dfw_dbg!(
            "objective: gate PASS, condition={cond:?}, rule={}",
            rule.id
        );

        // Deduplicate and save.
        let crashes_dir = self.cfg.corpus.output_dir.join("crashes");
        let dedup = DivergenceDeduplicator::new(&self.cfg.dedup);
        match dedup.try_save(
            &rule.id,
            input.bytes(),
            &crashes_dir,
            &rule.id,
            &self.cfg.corpus.file_extension,
        ) {
            Ok(Some(hash)) => {
                eprintln!("[divergence] new: crashes/{}/", rule.id);
                // Write the coverage sidecar next to the saved input, if the
                // executor captured edge sets for this iteration (it does on
                // candidate-finding iterations — which this is). `map_size` is
                // the real configured bitmap size (usize), same value used for
                // bitmap_len / AFL_MAP_SIZE.
                if let (Some(v1c), Some(v2c)) = (&obs.v1_coverage, &obs.v2_coverage) {
                    let cov_path = crashes_dir
                        .join(&rule.id)
                        .join(format!("{:016x}.cov.json", hash));
                    if let Err(e) = crate::cov_dump::write_cov_json(
                        &cov_path, v1c, v2c, self.cfg.fuzzer.map_size,
                    ) {
                        eprintln!("[divergence] warning: failed to write coverage sidecar: {e}");
                    }
                }
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(e) => {
                eprintln!("[divergence] save error: {e}");
                Ok(false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a ProcessResult that exited normally with the given code.
    fn exited(code: i32) -> ProcessResult {
        ProcessResult {
            is_signaled: false,
            exit_code: Some(code),
            signal_num: None,
            stderr: Vec::new(),
            stdout: Vec::new(),
        }
    }

    /// Build a ProcessResult that was killed by a signal.
    fn signaled(sig: i32) -> ProcessResult {
        ProcessResult {
            is_signaled: true,
            exit_code: None,
            signal_num: Some(sig),
            stderr: Vec::new(),
            stdout: Vec::new(),
        }
    }

    // ── Signal conditions are mutually exclusive ────────────────────────────

    #[test]
    fn v1_signaled_v2_normal() {
        let r1 = signaled(11); // SIGSEGV
        let r2 = exited(0);
        assert_eq!(detect_condition(&r1, &r2, false), Some(ConditionKind::V1SignalKilled));
    }

    #[test]
    fn v1_normal_v2_signaled() {
        let r1 = exited(0);
        let r2 = signaled(11);
        assert_eq!(detect_condition(&r1, &r2, false), Some(ConditionKind::V2SignalKilled));
    }

    #[test]
    fn both_signaled() {
        let r1 = signaled(11);
        let r2 = signaled(6); // SIGABRT
        assert_eq!(detect_condition(&r1, &r2, false), Some(ConditionKind::BothSignalKilled));
    }

    // ── Exit code divergence ────────────────────────────────────────────────

    #[test]
    fn exit_codes_differ() {
        let r1 = exited(0);
        let r2 = exited(1);
        assert_eq!(detect_condition(&r1, &r2, false), Some(ConditionKind::ExitCodesDiffer));
    }

    #[test]
    fn exit_codes_same_no_divergence() {
        let r1 = exited(0);
        let r2 = exited(0);
        assert_eq!(detect_condition(&r1, &r2, false), None);
    }

    // ── Output divergence ───────────────────────────────────────────────────

    #[test]
    fn output_differs_when_exits_match() {
        let r1 = exited(0);
        let r2 = exited(0);
        assert_eq!(detect_condition(&r1, &r2, true), Some(ConditionKind::OutputDiffers));
    }

    #[test]
    fn output_differs_ignored_when_exit_codes_differ() {
        // ExitCodesDiffer takes precedence over OutputDiffers.
        let r1 = exited(0);
        let r2 = exited(1);
        assert_eq!(detect_condition(&r1, &r2, true), Some(ConditionKind::ExitCodesDiffer));
    }

    #[test]
    fn output_differs_ignored_when_signaled() {
        // Signal conditions take precedence over OutputDiffers.
        let r1 = exited(0);
        let r2 = signaled(11);
        assert_eq!(detect_condition(&r1, &r2, true), Some(ConditionKind::V2SignalKilled));
    }

    // ── No divergence ───────────────────────────────────────────────────────

    #[test]
    fn no_divergence_identical_results() {
        let r1 = exited(0);
        let r2 = exited(0);
        assert_eq!(detect_condition(&r1, &r2, false), None);
    }

    #[test]
    fn no_divergence_both_exit_nonzero_same() {
        // Both exit 1 (e.g., both hit ASAN) — not a divergence.
        let r1 = exited(1);
        let r2 = exited(1);
        assert_eq!(detect_condition(&r1, &r2, false), None);
    }

    // ── patch_reached_for tests ─────────────────────────────────────────────

    use crate::config::*;
    use crate::observer::DiffObserver;
    use dfw_common::divergence::DivergenceRule;
    use std::path::PathBuf;

    /// Build a minimal &'static CveConfig for tests.
    fn leaked_cfg(mode: GateMode, marker_count: usize, rules: Vec<DivergenceRule>) -> &'static CveConfig {
        let cfg = CveConfig {
            target: TargetConfig {
                v1_bin: "/bin/v1".into(),
                v2_bin: "/bin/v2".into(),
                v1_args: vec![],
                v2_args: vec![],
                v1_setup_args: None,
                v2_setup_args: None,
                v1_workdir: None,
                v2_workdir: None,
                asan_options: "halt_on_error=1".into(),
                stderr_buf_bytes: 1024,
                stdout_buf_bytes: 1024,
                timeout_ms: 1000,
                forkserver: true,
            },
            output: OutputConfig {
                comparison: OutputComparison::None,
                file_extension: String::new(),
                diff_command: None,
                compare_stdout: false,
            },
            gate: GateConfig {
                mode,
                marker_count,
            },
            dedup: DedupConfig {
                strategy: DedupStrategy::FullContent,
                regions: vec![],
            },
            divergence: DivergenceConfig { rules },
            corpus: CorpusConfig {
                seeds_dir: PathBuf::from("/tmp"),
                output_dir: PathBuf::from("/tmp"),
                file_extension: "bin".into(),
            },
            fuzzer: FuzzerConfig { map_size: 65536, max_seconds: None },
        };
        Box::leak(Box::new(cfg))
    }

    fn simple_rule() -> DivergenceRule {
        DivergenceRule {
            id: "r".into(),
            condition: dfw_common::divergence::ConditionKind::ExitCodesDiffer,
            predicates: vec![],
        }
    }

    #[test]
    fn patch_tag_feedback_reads_observer_booleans_in_any_mode() {
        // gate.mode = "any". When observer says patch_reached_v1 = true, the
        // feedback should consider the patch reached.
        let cfg = leaked_cfg(GateMode::Any, 1, vec![simple_rule()]);
        let mut obs = DiffObserver::new("diff");
        obs.patch_reached_v1 = true;
        obs.v1 = Some(ProcessResult::default());
        obs.v2 = Some(ProcessResult::default());

        let reached = patch_reached_for(cfg, &obs);
        assert!(reached, "any-mode + observer.patch_reached_v1=true should report reached");
    }

    #[test]
    fn patch_reached_for_false_when_neither_observer_flag_set() {
        let cfg = leaked_cfg(GateMode::Any, 1, vec![simple_rule()]);
        let mut obs = DiffObserver::new("diff");
        obs.patch_reached_v1 = false;
        obs.patch_reached_v2 = false;
        obs.v1 = Some(ProcessResult::default());
        obs.v2 = Some(ProcessResult::default());

        let reached = patch_reached_for(cfg, &obs);
        assert!(!reached);
    }

    #[test]
    fn divergence_objective_uses_bitmap_in_any_mode() {
        // Verifies that the gate decision in DivergenceObjective::is_interesting
        // calls patch_reached_for() which now reads bitmap-byte booleans.
        let cfg = leaked_cfg(GateMode::Any, 1, vec![]);
        let mut obs = DiffObserver::new("diff");
        obs.patch_reached_v2 = true;
        obs.v1 = Some(ProcessResult::default());
        obs.v2 = Some(ProcessResult::default());
        assert!(patch_reached_for(cfg, &obs));
    }
}

//! DiffObserver — stores the ProcessResult for each version after a run.

use dfw_common::divergence::ProcessResult;
use libafl::{
    executors::ExitKind,
    inputs::UsesInput,
    observers::Observer,
};
use libafl_bolts::Named;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

/// Holds the last ProcessResult for v1 and v2, plus the cond4 output-differs
/// flag set by the executor after comparing output files/dirs.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct DiffObserver {
    name: Cow<'static, str>,
    pub v1: Option<ProcessResult>,
    pub v2: Option<ProcessResult>,
    /// True when the executor found that v1 and v2 produced different outputs.
    pub output_differs: bool,
    /// True when v1's run set the bitmap patch-marker (any/all combine).
    pub patch_reached_v1: bool,
    /// True when v2's run set the bitmap patch-marker (any/all combine).
    pub patch_reached_v2: bool,
    /// Edge set (sorted non-zero bitmap indices) for v1's last run, populated
    /// by the executor only when coverage capture is requested (candidate
    /// finding, or forced during the seed-baseline pass). `None` otherwise.
    pub v1_coverage: Option<Vec<u32>>,
    /// Edge set for v2's last run. See `v1_coverage`.
    pub v2_coverage: Option<Vec<u32>>,
}

impl DiffObserver {
    pub fn new(name: impl Into<Cow<'static, str>>) -> Self {
        Self {
            name: name.into(),
            v1: None,
            v2: None,
            output_differs: false,
            patch_reached_v1: false,
            patch_reached_v2: false,
            v1_coverage: None,
            v2_coverage: None,
        }
    }

    /// Get both results.  Panics if called before execution.
    pub fn results(&self) -> (&ProcessResult, &ProcessResult) {
        (
            self.v1.as_ref().expect("v1 result not set"),
            self.v2.as_ref().expect("v2 result not set"),
        )
    }
}

impl Named for DiffObserver {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

// LibAFL 0.13: Observer<S> takes 1 generic param (S: UsesInput); input is S::Input.
impl<S: UsesInput> Observer<S> for DiffObserver {
    fn pre_exec(&mut self, _state: &mut S, _input: &S::Input) -> Result<(), libafl::Error> {
        self.v1 = None;
        self.v2 = None;
        self.output_differs = false;
        self.patch_reached_v1 = false;
        self.patch_reached_v2 = false;
        self.v1_coverage = None;
        self.v2_coverage = None;
        Ok(())
    }

    fn post_exec(
        &mut self,
        _state: &mut S,
        _input: &S::Input,
        _exit_kind: &ExitKind,
    ) -> Result<(), libafl::Error> {
        // Results are written by the executor directly before post_exec.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libafl::inputs::BytesInput;
    use libafl_bolts::rands::StdRand;
    use libafl::corpus::InMemoryCorpus;
    use libafl::state::StdState;

    fn make_state() -> StdState<BytesInput, InMemoryCorpus<BytesInput>, StdRand, InMemoryCorpus<BytesInput>> {
        StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::<BytesInput>::new(),
            InMemoryCorpus::<BytesInput>::new(),
            &mut (),
            &mut (),
        )
        .unwrap()
    }

    #[test]
    fn diff_observer_starts_with_patch_not_reached() {
        let obs = DiffObserver::new("diff");
        assert!(!obs.patch_reached_v1);
        assert!(!obs.patch_reached_v2);
    }

    #[test]
    fn diff_observer_pre_exec_resets_patch_flags() {
        let mut obs = DiffObserver::new("diff");
        obs.patch_reached_v1 = true;
        obs.patch_reached_v2 = true;
        obs.output_differs = true;

        let mut state = make_state();
        let input = BytesInput::new(vec![0u8]);
        Observer::<StdState<BytesInput, InMemoryCorpus<BytesInput>, StdRand, InMemoryCorpus<BytesInput>>>::pre_exec(
            &mut obs, &mut state, &input,
        ).unwrap();

        assert!(!obs.patch_reached_v1);
        assert!(!obs.patch_reached_v2);
        assert!(!obs.output_differs);
    }
}

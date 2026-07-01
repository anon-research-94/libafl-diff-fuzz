//! Two-tier corpus scheduler that prioritises patch-reaching inputs.
//!
//! `PatchPriorityScheduler` maintains a "hot" list of corpus entries tagged
//! with `PatchReachedMeta` (i.e. inputs that triggered PATCH_REACHED in at
//! least one program version).  On each scheduling decision it picks from the
//! hot list with probability `hot_ratio/100`, falling back to a standard
//! full-queue rotation otherwise.
//!
//! Within the hot list entries are kept sorted by ascending input size so that
//! smaller, faster inputs are tried first — a lightweight approximation of
//! AFL++'s "favoured entries" heuristic.

use crate::feedback::PatchReachedMeta;
use libafl::{
    HasMetadata,
    corpus::{Corpus, CorpusId},
    schedulers::Scheduler,
    state::{HasCorpus, HasRand, State, UsesState},
    Error,
};
use libafl_bolts::{HasLen, rands::Rand};
use std::marker::PhantomData;

pub struct PatchPriorityScheduler<S> {
    /// Corpus IDs of entries that reached PATCH_REACHED, sorted by input size
    /// (ascending) so smaller inputs are scheduled first within the hot tier.
    hot: Vec<CorpusId>,
    hot_cursor: usize,
    /// Probability (0–100) of picking from the hot list on each call to
    /// `next`.  When the hot list is empty all picks fall through to the
    /// standard full-queue rotation.
    hot_ratio: usize,
    phantom: PhantomData<S>,
}

impl<S> PatchPriorityScheduler<S> {
    /// `hot_ratio` is the percentage (0–100) of scheduling decisions that
    /// should come from the hot (patch-reaching) list.  75 is a good default.
    pub fn new(hot_ratio: usize) -> Self {
        Self {
            hot: Vec::new(),
            hot_cursor: 0,
            hot_ratio: hot_ratio.min(100),
            phantom: PhantomData,
        }
    }
}

impl<S> UsesState for PatchPriorityScheduler<S>
where
    S: State,
{
    type State = S;
}

impl<S> Scheduler for PatchPriorityScheduler<S>
where
    S: State + HasCorpus + HasRand,
    <S as libafl::inputs::UsesInput>::Input: HasLen,
{
    fn on_add(&mut self, state: &mut S, id: CorpusId) -> Result<(), Error> {
        let tc = state.corpus().get(id)?.borrow();
        if tc.has_metadata::<PatchReachedMeta>() {
            // Read input length for sorting (shared borrow; avoids cached_len's &mut).
            let len = tc.input().as_ref().map(|i| i.len()).unwrap_or(usize::MAX);
            drop(tc);

            // Insertion-sort by size to keep the hot list in ascending order.
            let pos = self.hot.partition_point(|&existing| {
                state
                    .corpus()
                    .get(existing)
                    .ok()
                    .and_then(|r| r.try_borrow().ok())
                    .map(|t| t.input().as_ref().map(|i| i.len()).unwrap_or(usize::MAX))
                    .unwrap_or(usize::MAX)
                    <= len
            });
            self.hot.insert(pos, id);

            eprintln!("[scheduler] hot={} (added id={:?}, len={})", self.hot.len(), id, len);
        }
        Ok(())
    }

    fn next(&mut self, state: &mut S) -> Result<CorpusId, Error> {
        if state.corpus().count() == 0 {
            return Err(Error::empty("corpus is empty"));
        }

        // Prefer hot entries at the configured ratio.
        if !self.hot.is_empty() && state.rand_mut().below(100) < self.hot_ratio {
            let id = self.hot[self.hot_cursor % self.hot.len()];
            self.hot_cursor = self.hot_cursor.wrapping_add(1);
            self.set_current_scheduled(state, Some(id))?;
            return Ok(id);
        }

        // Standard queue rotation through the full corpus.
        let id = match *state.corpus().current() {
            Some(cur) => state
                .corpus()
                .next(cur)
                .unwrap_or_else(|| state.corpus().first().unwrap()),
            None => state.corpus().first().unwrap(),
        };
        self.set_current_scheduled(state, Some(id))?;
        Ok(id)
    }
}

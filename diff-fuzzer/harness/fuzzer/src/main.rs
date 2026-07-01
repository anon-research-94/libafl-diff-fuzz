//! Differential fuzzer binary.
//!
//! Usage: fuzzer <runtime_config.toml>
//!
//! ## Corpus and scheduling strategy
//!
//! **Corpus admission** is coverage-only: any input that causes either program
//! version to execute previously-unseen code paths enters the corpus.
//!
//! **Patch tagging**: `PatchTagFeedback` silently labels each new corpus entry
//! with `PatchReachedMeta` when the input triggered any reserved patch-marker
//! bitmap byte in either version.
//!
//! **Scheduling**: `PatchPriorityScheduler` picks from "hot" (tagged) entries
//! 75% of the time and from the full corpus the remaining 25%, giving most
//! mutation energy to inputs already near the divergence point while continuing
//! to explore new coverage.  Hot entries are kept sorted by input size so that
//! smaller, faster inputs are tried first.
//!
//! **Solutions** require PATCH_REACHED AND a divergence rule match

mod config;
mod coverage;
mod cov_dump;
#[macro_use]
mod debug;
mod dedup;
mod executor;
mod forkserver_executor;
mod feedback;
mod monitor;
mod observer;
mod output_diff;
mod scheduler;

use config::{CveConfig, OutputComparison};
use coverage::AfllBitmap;
use executor::DiffProcessExecutor;
use feedback::{DivergenceObjective, PatchTagFeedback};
use monitor::MonotonicMonitor;
use observer::DiffObserver;
use output_diff::{ExternalComparer, NoneComparer, OutputComparer, SmartDirComparer, SmartFileComparer};
use scheduler::PatchPriorityScheduler;

use libafl::{
    corpus::OnDiskCorpus,
    events::SimpleEventManager,
    executors::{Executor, HasObservers},
    feedbacks::{CombinedFeedback, LogicEagerOr, MaxMapFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::BytesInput,
    mutators::{havoc_mutations, scheduled::StdScheduledMutator},
    observers::{HitcountsMapObserver, StdMapObserver},
    stages::StdMutationalStage,
    state::{HasCorpus, StdState},
};
use libafl_bolts::{
    current_nanos,
    rands::StdRand,
    tuples::{tuple_list, MatchName},
};
use std::{fs, path::PathBuf, time::{Duration, Instant}};

/// Pre-flight check: spawn v1 with `AFL_DEBUG=1` (and no `__AFL_SHM_ID`) so the AFL++
/// runtime prints the binary's edge count via `__afl_final_loc`.  Compare it to the
/// configured `map_size`.  If `map_size` is smaller, warn loudly
fn preflight_map_size_check(cfg: &CveConfig) {
    use std::process::{Command, Stdio};

    let mut cmd = Command::new(&cfg.target.v1_bin);
    cmd.env("AFL_DEBUG", "1");
    cmd.env_remove("__AFL_SHM_ID");
    cmd.stdin(Stdio::null());
    cmd.stderr(Stdio::piped());
    cmd.stdout(Stdio::null());

    // get the edge count regardless of the program's exit status.
    let output = match cmd.output() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[fuzzer] preflight: skipped (failed to spawn {}: {e})", cfg.target.v1_bin);
            return;
        }
    };

    let stderr = String::from_utf8_lossy(&output.stderr);
    let final_loc: Option<usize> = stderr
        .lines()
        .filter_map(|l| {
            let i = l.find("__afl_final_loc =")?;
            let rest = &l[i + "__afl_final_loc =".len()..];
            rest.trim().split_whitespace().next()?.parse().ok()
        })
        .last();

    let n_markers = cfg.gate.n_markers();
    match final_loc {
        Some(n) => {
            let required = n + n_markers;
            if cfg.fuzzer.map_size < required {
                let next_p2 = required.next_power_of_two();
                eprintln!();
                eprintln!("[fuzzer] *** WARNING: map_size too small ***");
                eprintln!("[fuzzer]   configured map_size = {}", cfg.fuzzer.map_size);
                eprintln!("[fuzzer]   v1 binary edge count = {}", n);
                eprintln!("[fuzzer]   reserved patch markers = {}", n_markers);
                eprintln!("[fuzzer]   required map_size >= {} (edges + markers)", required);
                eprintln!("[fuzzer]   At runtime AFL++ will reinit shmem and the second shmat()");
                eprintln!("[fuzzer]   typically triggers \"AddressSanitizer: nested bug\", aborting");
                eprintln!("[fuzzer]   every child before main() completes.  Corpus will stay at 1");
                eprintln!("[fuzzer]   and no divergences will be saved (silent-failure mode).");
                eprintln!("[fuzzer]   Recommended fix: set map_size >= {} (next power of 2 = {}).",
                    required, next_p2);
                eprintln!();
            } else {
                eprintln!("[fuzzer] preflight: map_size={} >= __afl_final_loc+markers={} ok",
                    cfg.fuzzer.map_size, required);
            }
        }
        None => {
            eprintln!("[fuzzer] preflight: __afl_final_loc not detected in v1 stderr (binary may lack AFL++ instrumentation)");
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <runtime_config.toml>", args[0]);
        std::process::exit(1);
    }

    let cfg_path = PathBuf::from(&args[1]);
    let cfg = CveConfig::load(&cfg_path).unwrap_or_else(|e| {
        eprintln!("Failed to load config {}: {e}", cfg_path.display());
        std::process::exit(1);
    });
    // Leak cfg for 'static lifetime (required by feedbacks).
    let cfg: &'static CveConfig = Box::leak(Box::new(cfg));

    // Pre-flight: warn if map_size is too small for the v1 binary's edge count
    preflight_map_size_check(cfg);

    // Ensure output directories exist.
    fs::create_dir_all(&cfg.corpus.output_dir).expect("create output_dir");
    fs::create_dir_all(cfg.corpus.output_dir.join("crashes")).expect("create crashes dir");
    let corpus_dir = cfg.corpus.output_dir.join("corpus");
    fs::create_dir_all(&corpus_dir).expect("create corpus dir");

    let tmp_dir = std::env::temp_dir().join(format!("dfw_{}", std::process::id()));
    fs::create_dir_all(&tmp_dir).expect("create tmp_dir");

    // ── Coverage bitmaps (one per version) ───────────────────────────────────

    let map_size = cfg.fuzzer.map_size;
    // Both bitmaps must outlive their observers and the executor (all local to main).
    let mut v1_bitmap = AfllBitmap::new(map_size).expect("allocate v1 AFL++ bitmap");
    let v1_bitmap_ptr = v1_bitmap.as_mut_ptr();
    let v1_shmem_id   = v1_bitmap.id_str();

    let mut v2_bitmap = AfllBitmap::new(map_size).expect("allocate v2 AFL++ bitmap");
    let v2_bitmap_ptr = v2_bitmap.as_mut_ptr();
    let v2_shmem_id   = v2_bitmap.id_str();

    let bitmap_len = v1_bitmap.len(); // both are map_size bytes

    // Safety: ptrs are valid for bitmap_len bytes; bitmaps live until end of main.
    let v1_raw_observer: StdMapObserver<u8, false> = unsafe {
        StdMapObserver::from_mut_ptr("v1-coverage", v1_bitmap_ptr, bitmap_len)
    };
    let v2_raw_observer: StdMapObserver<u8, false> = unsafe {
        StdMapObserver::from_mut_ptr("v2-coverage", v2_bitmap_ptr, bitmap_len)
    };

    // Wrap with AFL++ power-of-2 hit-count bucketing to reduce corpus bloat.
    let v1_coverage_observer = HitcountsMapObserver::new(v1_raw_observer);
    let v2_coverage_observer = HitcountsMapObserver::new(v2_raw_observer);

    // Keep input if EITHER version finds new coverage.
    let v1_map_feedback = MaxMapFeedback::new(&v1_coverage_observer);
    let v2_map_feedback = MaxMapFeedback::new(&v2_coverage_observer);
    let coverage_feedback = CombinedFeedback::<_, _, LogicEagerOr, _>::new(
        v1_map_feedback, v2_map_feedback,
    );

    // ── Diff observer ─────────────────────────────────────────────────────────

    let diff_observer = DiffObserver::new("diff");

    // ── Output comparer ───────────────────────────────────────────────────────

    let comparer: Box<dyn OutputComparer> = if let Some(ref cmd) = cfg.output.diff_command {
        Box::new(ExternalComparer::new(cmd, &cfg.output.file_extension, cfg.target.timeout_ms))
    } else {
        match cfg.output.comparison {
            OutputComparison::None => Box::new(NoneComparer),
            OutputComparison::File => Box::new(SmartFileComparer::new(&cfg.output.file_extension)),
            OutputComparison::Dir  => Box::new(SmartDirComparer),
        }
    };

    // ── Observers tuple ───────────────────────────────────────────────────────

    let observers = tuple_list!(v1_coverage_observer, v2_coverage_observer, diff_observer);

    // ── Feedbacks and objective ───────────────────────────────────────────────

    // Corpus feedback: keep any input that improves coverage of either version.
    // PatchTagFeedback never gates admission (is_interesting = false) but tags
    // each new corpus entry with PatchReachedMeta when PATCH_REACHED fires, so
    // PatchPriorityScheduler can identify and prioritise those entries.
    let patch_tag = PatchTagFeedback::new(cfg);
    let mut feedback = CombinedFeedback::<_, _, LogicEagerOr, _>::new(coverage_feedback, patch_tag);

    let mut objective = DivergenceObjective::new(cfg);

    // ── State ─────────────────────────────────────────────────────────────────

    let corpus = OnDiskCorpus::<BytesInput>::new(&corpus_dir).expect("create on-disk corpus");
    let solutions = OnDiskCorpus::new(cfg.corpus.output_dir.join("solutions"))
        .expect("create solutions corpus");

    let mut state = StdState::new(
        StdRand::with_seed(current_nanos()),
        corpus,
        solutions,
        &mut feedback,
        &mut objective,
    )
    .expect("create state");

    // ── Event manager ─────────────────────────────────────────────────────────

    let monitor = MonotonicMonitor::new(|s| eprintln!("[libafl] {s}"));
    let mut mgr = SimpleEventManager::new(monitor);

    // ── Executor ──────────────────────────────────────────────────────────────

    // Compute campaign deadline from max_seconds so the executor can enforce it
    // per-execution (rather than only between fuzz_one() calls).
    let deadline = cfg.fuzzer.max_seconds
        .filter(|&s| s > 0)
        .map(|s| Instant::now() + Duration::from_secs(s));

    // Safety: v1/v2 bitmap ptrs are valid for bitmap_len bytes for the duration of main().
    use forkserver_executor::{DiffExecutor, DiffForkserverExecutor};

    // Self-defending gate: the forkserver executor can now capture stdout (via
    // FS_OPT_STDOUT negotiated in the handshake with the modified AFL runtime),
    // but it still cannot drive a two-step setup+main invocation. Configs that
    // use `setup_args` must run on the fork+exec DiffProcessExecutor.
    // validate_configs enforces this statically; this runtime guard makes the
    // binary refuse a mis-set config rather than silently dropping the setup
    // step. (For capture configs against a binary built with a stock AFL that
    // does NOT advertise FS_OPT_STDOUT, the handshake itself errors out with a
    // precise message.)
    if cfg.target.forkserver
        && (cfg.target.v1_setup_args.is_some() || cfg.target.v2_setup_args.is_some())
    {
        eprintln!(
            "[fuzzer] FATAL: target.forkserver=true but this config uses setup_args, \
             which the forkserver protocol cannot drive. Set [target] forkserver = false."
        );
        std::process::exit(1);
    }

    let mut executor = if cfg.target.forkserver {
        let fe = unsafe {
            DiffForkserverExecutor::new(
                cfg, observers,
                v1_bitmap_ptr, v1_shmem_id,
                v2_bitmap_ptr, v2_shmem_id,
                bitmap_len, comparer, tmp_dir.clone(), deadline,
            )
        }.expect("spawn forkserver executor");
        DiffExecutor::Forkserver(fe)
    } else {
        let pe = unsafe {
            DiffProcessExecutor::new(
                cfg, observers,
                v1_bitmap_ptr, v1_shmem_id,
                v2_bitmap_ptr, v2_shmem_id,
                bitmap_len, comparer, tmp_dir.clone(), deadline,
            )
        };
        DiffExecutor::Process(pe)
    };

    // ── Scheduler and fuzzer ──────────────────────────────────────────────────

    // Hot (PATCH_REACHED) entries are chosen 75% of the time; 25% falls
    // through to full-queue rotation to keep discovering new coverage.
    let scheduler = PatchPriorityScheduler::new(75);
    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

    // ── Load seeds ────────────────────────────────────────────────────────────

    // Auto-detect resume: if the on-disk corpus already has entries from a
    // previous run, reload from there.  Otherwise start fresh from seeds_dir.
    let has_saved_corpus = fs::read_dir(&corpus_dir)
        .map(|mut d| d.next().is_some())
        .unwrap_or(false);

    if has_saved_corpus {
        eprintln!("[fuzzer] resume mode: reloading corpus from {}", corpus_dir.display());
        state
            .load_initial_inputs(
                &mut fuzzer,
                &mut executor,
                &mut mgr,
                &[corpus_dir.clone()],
            )
            .expect("load corpus");
    } else if cfg.corpus.seeds_dir.exists() {
        eprintln!("[fuzzer] fresh run: loading seeds from {}", cfg.corpus.seeds_dir.display());
        state
            .load_initial_inputs(
                &mut fuzzer,
                &mut executor,
                &mut mgr,
                &[cfg.corpus.seeds_dir.clone()],
            )
            .expect("load seeds");
    } else {
        eprintln!("Warning: seeds_dir '{}' not found; starting with 1-byte seed", cfg.corpus.seeds_dir.display());
    }

    // If seeds all diverged immediately they become objectives (solutions) but not
    // corpus entries, leaving the mutation corpus empty.  Force-add seed files
    // directly so the fuzzer has something to mutate.
    {
        use libafl::corpus::Corpus;
        if state.corpus().count() == 0 {
            eprintln!("[fuzzer] corpus empty after load; force-adding seeds for mutation");
            let mut added = 0usize;
            if cfg.corpus.seeds_dir.exists() {
                if let Ok(rd) = fs::read_dir(&cfg.corpus.seeds_dir) {
                    for entry in rd.flatten() {
                        let p = entry.path();
                        if p.is_file() {
                            if let Ok(bytes) = fs::read(&p) {
                                let _ = state.corpus_mut().add(
                                    libafl::corpus::Testcase::new(BytesInput::new(bytes))
                                );
                                added += 1;
                            }
                        }
                    }
                }
            }
            if added == 0 {
                state
                    .corpus_mut()
                    .add(libafl::corpus::Testcase::new(BytesInput::new(vec![0u8])))
                    .expect("add fallback seed");
            }
        }
    }

    // ── Seed baseline coverage ────────────────────────────────────────────────
    // Capture each seed's v1/v2 edge set once, as a baseline the offline
    // compare_coverage.py tool diffs saved findings against. Force-capture so
    // we get coverage for every seed, not just ones that happen to diverge.
    if cfg.corpus.seeds_dir.exists() {
        let seeds_cov_dir = cfg.corpus.output_dir.join("seeds_coverage");
        let _ = fs::create_dir_all(&seeds_cov_dir);
        executor.set_force_coverage(true);
        if let Ok(rd) = fs::read_dir(&cfg.corpus.seeds_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let Ok(bytes) = fs::read(&p) else { continue };
                let input = BytesInput::new(bytes);
                // Run the seed once; the executor writes edge sets into the observer.
                if executor
                    .run_target(&mut fuzzer, &mut state, &mut mgr, &input)
                    .is_err()
                {
                    eprintln!("[fuzzer] baseline: run failed for seed {}", p.display());
                    continue;
                }
                #[allow(deprecated)] // match_name: no replacement in libafl_bolts 0.13
                let (v1c, v2c) = {
                    let obs_ref = executor.observers();
                    match obs_ref.match_name::<DiffObserver>("diff") {
                        Some(o) => (o.v1_coverage.clone(), o.v2_coverage.clone()),
                        None => (None, None),
                    }
                };
                if let (Some(v1c), Some(v2c)) = (v1c, v2c) {
                    let name = p.file_name().unwrap().to_string_lossy();
                    let cov_path = seeds_cov_dir.join(format!("{name}.cov.json"));
                    if let Err(e) =
                        cov_dump::write_cov_json(&cov_path, &v1c, &v2c, cfg.fuzzer.map_size)
                    {
                        eprintln!("[fuzzer] baseline: failed to write {}: {e}", cov_path.display());
                    }
                }
            }
        }
        executor.set_force_coverage(false);
        eprintln!("[fuzzer] seed baseline coverage written to {}", seeds_cov_dir.display());
    }

    // ── Stages ────────────────────────────────────────────────────────────────

    // Stage 1: low-stack pass — max_stack_pow = 0 yields 1 << 1 = 2 mutations per execution.
    // Approximates AFL++'s deterministic bitflip/arith stages.
    let single_mutator = StdScheduledMutator::with_max_stack_pow(havoc_mutations(), 0);

    // Stage 2: full havoc — random stacks of up to 2^7 = 128 mutations per execution.
    let havoc_mutator = StdScheduledMutator::new(havoc_mutations());

    let mut stages = tuple_list!(
        StdMutationalStage::new(single_mutator),
        StdMutationalStage::new(havoc_mutator),
    );

    // ── Run loop ──────────────────────────────────────────────────────────────

    loop {
        // Enforces the deadline per-execution (so we stop mid-stage),
        // but also check here for a clean exit between fuzz_one() calls.
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                let limit = cfg.fuzzer.max_seconds.unwrap_or(0);
                eprintln!("[fuzzer] reached max_seconds={limit}, exiting");
                break;
            }
        }

        fuzzer
            .fuzz_one(&mut stages, &mut executor, &mut state, &mut mgr)
            .expect("fuzz_one");
    }

    let _ = fs::remove_dir_all(&tmp_dir);
    // Keep bitmaps alive until here to ensure raw ptr validity.
    drop(v1_bitmap);
    drop(v2_bitmap);
}

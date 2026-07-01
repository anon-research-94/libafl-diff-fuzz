//! DiffProcessExecutor — fork+exec v1 and v2, collect ProcessResult from waitpid.

use crate::{
    config::{CveConfig, OutputComparison, expand_args, expand_workdir},
    observer::DiffObserver,
    output_diff::OutputComparer,
};
use dfw_common::divergence::ProcessResult;
use libafl::{
    Error,
    executors::{Executor, ExitKind, HasObservers},
    inputs::{BytesInput, HasMutatorBytes, UsesInput},
    observers::{ObserversTuple, UsesObservers},
    state::{HasExecutions, State, UsesState},
};
use libafl_bolts::{
    Named,
    tuples::{MatchName, RefIndexable},
};
use nix::{
    fcntl::{OFlag, open},
    sys::{
        signal::{Signal, kill},
        stat::Mode,
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::{ForkResult, close, dup2, execvp, fork, pipe},
};
use std::{
    borrow::Cow,
    ffi::CString,
    fs,
    io::Read,
    marker::PhantomData,
    os::unix::io::{FromRawFd, RawFd},
    path::PathBuf,
    time::{Duration, Instant},
};

pub const STDOUT_FILENO: RawFd = 1;
pub const STDERR_FILENO: RawFd = 2;

/// Read from `pipe_read` until EOF, collecting at most `max_bytes` of data.
/// Owns the fd and closes it on drop (via `File::from_raw_fd`).
fn drain_pipe(pipe_read: RawFd, max_bytes: usize) -> Vec<u8> {
    let mut file = unsafe { fs::File::from_raw_fd(pipe_read as RawFd) };
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        match file.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let headroom = max_bytes.saturating_sub(buf.len());
                if headroom == 0 { continue; }
                buf.extend_from_slice(&tmp[..n.min(headroom)]);
            }
        }
    }
    buf
}

// ── DiffProcessExecutor ───────────────────────────────────────────────────────

pub struct DiffProcessExecutor<'cfg, OT, S> {
    cfg: &'cfg CveConfig,
    observers: OT,
    /// Raw pointers into the v1 and v2 AFL++ shmem bitmaps.
    /// Safety: the AfllBitmaps that own these regions must outlive this executor.
    v1_bitmap_ptr: *mut u8,
    v1_shmem_id:   String,
    v2_bitmap_ptr: *mut u8,
    v2_shmem_id:   String,
    bitmap_len: usize,
    comparer: Box<dyn OutputComparer>,
    tmp_dir: PathBuf,
    /// If set, `run_target` exits the process when this deadline is reached.
    /// This ensures the fuzzer stops promptly even mid-stage.
    deadline: Option<Instant>,
    /// When true, snapshot v1/v2 edge sets into the observer on EVERY run
    /// (used for the seed-baseline pass). When false, snapshot only on
    /// candidate-finding iterations.
    force_coverage: bool,
    _phantom: PhantomData<S>,
}

// Safety: *mut u8 is not Send by default; executor is only ever used on one thread.
unsafe impl<'cfg, OT: Send, S: Send> Send for DiffProcessExecutor<'cfg, OT, S> {}

impl<'cfg, OT, S> DiffProcessExecutor<'cfg, OT, S> {
    /// # Safety
    /// `v1_bitmap_ptr` and `v2_bitmap_ptr` must each point to valid allocations of
    /// `bitmap_len` bytes that remain valid for the lifetime of this executor.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn new(
        cfg: &'cfg CveConfig,
        observers: OT,
        v1_bitmap_ptr: *mut u8,
        v1_shmem_id:   String,
        v2_bitmap_ptr: *mut u8,
        v2_shmem_id:   String,
        bitmap_len: usize,
        comparer: Box<dyn OutputComparer>,
        tmp_dir: PathBuf,
        deadline: Option<Instant>,
    ) -> Self {
        let s = Self {
            cfg, observers,
            v1_bitmap_ptr, v1_shmem_id,
            v2_bitmap_ptr, v2_shmem_id,
            bitmap_len, comparer, tmp_dir,
            deadline,
            force_coverage: false,
            _phantom: PhantomData,
        };
        if cfg.target.v1_setup_args.is_some() || cfg.target.v2_setup_args.is_some() {
            eprintln!("[exec] two-step mode: setup args configured");
        }
        s
    }

    /// Force per-run coverage capture into the observer (used by the
    /// seed-baseline pass). When off, capture is conditional on a candidate
    /// finding (see `run_target`).
    pub fn set_force_coverage(&mut self, on: bool) {
        self.force_coverage = on;
    }

    fn clear_v1_bitmap(&mut self) {
        unsafe {
            std::slice::from_raw_parts_mut(self.v1_bitmap_ptr, self.bitmap_len).fill(0);
        }
    }

    fn clear_v2_bitmap(&mut self) {
        unsafe {
            std::slice::from_raw_parts_mut(self.v2_bitmap_ptr, self.bitmap_len).fill(0);
        }
    }

    /// Read the N reserved marker bytes from a bitmap (last N bytes).
    /// Returns the bytes in marker-index order: byte 0 = bitmap[map_size-1],
    /// byte 1 = bitmap[map_size-2], etc.
    fn read_markers(&self, bitmap_ptr: *const u8) -> Vec<u8> {
        let n = self.cfg.gate.n_markers();
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let offset = self.bitmap_len.saturating_sub(1 + i);
            // Safety: bitmap_ptr points to a valid region of bitmap_len bytes
            // for the lifetime of this executor; offset < bitmap_len.
            unsafe { out.push(*bitmap_ptr.add(offset)); }
        }
        out
    }

    fn write_input(&self, bytes: &[u8]) -> Result<PathBuf, Error> {
        let ext = if self.cfg.corpus.file_extension.is_empty() {
            "bin"
        } else {
            &self.cfg.corpus.file_extension
        };
        let hash = dfw_common::hash::djb2(bytes);
        let path = self.tmp_dir.join(format!("{:016x}.{}", hash, ext));
        fs::write(&path, bytes)
            .map_err(|e| Error::illegal_state(format!("write input: {e}")))?;
        Ok(path)
    }

    /// Fork+exec one version, optionally drain stdout via a thread, waitpid with
    /// timeout. `shmem_id` is exported as `__AFL_SHM_ID` in the child so
    /// AFL++-instrumented binaries write coverage into the correct (per-version)
    /// bitmap.
    ///
    /// NOTE: stderr-content divergence was retired. The child's stderr always
    /// goes to /dev/null and `ProcessResult.stderr` is always empty. The field
    /// is kept only for the setup-failure diagnostic below (which now prints an
    /// empty stderr — see run_target).
    fn run_one(
        &self,
        bin: &str,
        args: &[String],
        workdir: Option<PathBuf>,
        input_path: &str,
        output_path: &str,
        shmem_id: &str,
    ) -> Result<ProcessResult, Error> {
        let fuzzer_pid = std::process::id();
        let expanded = expand_args(args, input_path, fuzzer_pid, output_path);

        let c_bin = CString::new(bin)
            .map_err(|e| Error::illegal_argument(format!("bin nul: {e}")))?;
        let mut c_args: Vec<CString> = vec![c_bin.clone()];
        for a in &expanded {
            c_args.push(
                CString::new(a.as_str())
                    .map_err(|e| Error::illegal_argument(format!("arg nul: {e}")))?,
            );
        }

        // stderr-content divergence was retired: the child's stderr always goes
        // to /dev/null (no pipe, no drain thread). ProcessResult.stderr stays
        // empty. The reserved bitmap bytes carry the patch-reached signal.

        // Stdout pipe — created when compare_stdout is enabled OR any rule
        // predicate targets stdout.
        let capture_stdout = self.cfg.needs_stdout_capture();
        let stdout_fds = if capture_stdout {
            Some(pipe().map_err(|e| Error::illegal_state(format!("stdout pipe(): {e}")))?)
        } else {
            None
        };

        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                // stderr always goes to /dev/null (stderr-content divergence retired).
                if let Ok(devnull) = open("/dev/null", OFlag::O_WRONLY, Mode::empty()) {
                    let _ = dup2(devnull, STDERR_FILENO);
                    let _ = close(devnull);
                }

                // Wire stdout: to pipe if capturing, otherwise /dev/null.
                if let Some((stdout_read, stdout_write)) = stdout_fds {
                    let _ = close(stdout_read);
                    let _ = dup2(stdout_write, STDOUT_FILENO);
                    let _ = close(stdout_write);
                } else if let Ok(devnull) = open("/dev/null", OFlag::O_WRONLY, Mode::empty()) {
                    let _ = dup2(devnull, STDOUT_FILENO);
                    let _ = close(devnull);
                }

                if let Some(ref wd) = workdir {
                    let _ = fs::create_dir_all(wd);
                    let _ = std::env::set_current_dir(wd);
                }
                std::env::set_var(crate::coverage::AFL_SHM_ENV_VAR, shmem_id);
                std::env::set_var("AFL_MAP_SIZE", self.bitmap_len.to_string());
                std::env::set_var("ASAN_OPTIONS", &self.cfg.target.asan_options);
                let _ = execvp(&c_bin, &c_args);
                unsafe { libc::_exit(127) };
            }
            Ok(ForkResult::Parent { child }) => {
                // Spawn stdout drain thread if capturing.
                let stdout_handle = stdout_fds.map(|(stdout_read, stdout_write)| {
                    let _ = close(stdout_write);
                    let stdout_max = self.cfg.target.stdout_buf_bytes;
                    std::thread::spawn(move || drain_pipe(stdout_read, stdout_max))
                });

                let deadline =
                    Instant::now() + Duration::from_millis(self.cfg.target.timeout_ms);
                let wait_status = loop {
                    match waitpid(child, Some(WaitPidFlag::WNOHANG)) {
                        Ok(WaitStatus::StillAlive) => {
                            if Instant::now() >= deadline {
                                let _ = kill(child, Signal::SIGKILL);
                                let _ = waitpid(child, None);
                                break WaitStatus::Signaled(child, Signal::SIGKILL, false);
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Ok(status) => break status,
                        Err(_) => break WaitStatus::Exited(child, 127),
                    }
                };

                let stdout = stdout_handle
                    .map(|h| h.join().unwrap_or_default())
                    .unwrap_or_default();
                // stderr-content divergence retired: stderr is never captured.
                let stderr = Vec::new();

                Ok(match wait_status {
                    WaitStatus::Exited(_, code) => ProcessResult {
                        is_signaled: false,
                        exit_code:   Some(code),
                        signal_num:  None,
                        stderr,
                        stdout,
                    },
                    WaitStatus::Signaled(_, sig, _) => ProcessResult {
                        is_signaled: true,
                        exit_code:   None,
                        signal_num:  Some(sig as i32),
                        stderr:      Vec::new(),
                        stdout,
                    },
                    _ => ProcessResult {
                        is_signaled: false,
                        exit_code:   Some(127),
                        signal_num:  None,
                        stderr:      Vec::new(),
                        stdout,
                    },
                })
            }
            Err(e) => Err(Error::illegal_state(format!("fork(): {e}"))),
        }
    }

    fn resolve_output_paths(
        &self,
        fuzzer_pid: u32,
    ) -> Result<(Option<PathBuf>, Option<PathBuf>, Option<PathBuf>, Option<PathBuf>, String, String), Error>
    {
        let v1_wt = self.cfg.target.v1_workdir.as_deref();
        let v2_wt = self.cfg.target.v2_workdir.as_deref();

        match self.cfg.output.comparison {
            OutputComparison::None => {
                let wd1 = v1_wt.map(|t| expand_workdir(t, fuzzer_pid));
                let wd2 = v2_wt.map(|t| expand_workdir(t, fuzzer_pid));
                Ok((None, None, wd1, wd2, String::new(), String::new()))
            }
            OutputComparison::File => {
                let ext = &self.cfg.output.file_extension;
                let v1p = self.tmp_dir.join(format!("v1_{}.{}", fuzzer_pid, ext));
                let v2p = self.tmp_dir.join(format!("v2_{}.{}", fuzzer_pid, ext));
                let v1s = v1p.to_string_lossy().into_owned();
                let v2s = v2p.to_string_lossy().into_owned();
                let wd1 = v1_wt.map(|t| expand_workdir(t, fuzzer_pid));
                let wd2 = v2_wt.map(|t| expand_workdir(t, fuzzer_pid));
                Ok((Some(v1p), Some(v2p), wd1, wd2, v1s, v2s))
            }
            OutputComparison::Dir => {
                if let (Some(wt1), Some(wt2)) = (v1_wt, v2_wt) {
                    let wd1 = expand_workdir(wt1, fuzzer_pid);
                    let wd2 = expand_workdir(wt2, fuzzer_pid);
                    fs::create_dir_all(&wd1).map_err(|e| Error::illegal_state(format!("mkdir wd1: {e}")))?;
                    fs::create_dir_all(&wd2).map_err(|e| Error::illegal_state(format!("mkdir wd2: {e}")))?;
                    let s1 = wd1.to_string_lossy().into_owned();
                    let s2 = wd2.to_string_lossy().into_owned();
                    Ok((Some(wd1.clone()), Some(wd2.clone()), Some(wd1), Some(wd2), s1, s2))
                } else {
                    let v1p = self.tmp_dir.join(format!("out_v1_{}", fuzzer_pid));
                    let v2p = self.tmp_dir.join(format!("out_v2_{}", fuzzer_pid));
                    fs::create_dir_all(&v1p).map_err(|e| Error::illegal_state(format!("mkdir v1_out: {e}")))?;
                    fs::create_dir_all(&v2p).map_err(|e| Error::illegal_state(format!("mkdir v2_out: {e}")))?;
                    let s1 = v1p.to_string_lossy().into_owned();
                    let s2 = v2p.to_string_lossy().into_owned();
                    Ok((Some(v1p), Some(v2p), None, None, s1, s2))
                }
            }
        }
    }
}

// ── LibAFL trait impls ────────────────────────────────────────────────────────

impl<'cfg, OT, S> Named for DiffProcessExecutor<'cfg, OT, S> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("DiffProcessExecutor");
        &NAME
    }
}

// UsesState declares the State type; UsesInput is derived from it via blanket impl.
impl<'cfg, OT, S> UsesState for DiffProcessExecutor<'cfg, OT, S>
where
    S: State + UsesInput<Input = BytesInput>,
{
    type State = S;
}

impl<'cfg, OT, S> UsesObservers for DiffProcessExecutor<'cfg, OT, S>
where
    OT: ObserversTuple<S>,
    S: State + UsesInput<Input = BytesInput>,
{
    type Observers = OT;
}

impl<'cfg, OT, S> HasObservers for DiffProcessExecutor<'cfg, OT, S>
where
    OT: ObserversTuple<S>,
    S: State + UsesInput<Input = BytesInput>,
{
    fn observers(&self) -> RefIndexable<&OT, OT> {
        RefIndexable::from(&self.observers)
    }

    fn observers_mut(&mut self) -> RefIndexable<&mut OT, OT> {
        RefIndexable::from(&mut self.observers)
    }
}

#[allow(deprecated)] // match_name_mut replacement API not available in libafl_bolts 0.13
impl<'cfg, OT, S, EM, Z> Executor<EM, Z> for DiffProcessExecutor<'cfg, OT, S>
where
    OT: ObserversTuple<S> + MatchName,
    S: State + UsesInput<Input = BytesInput> + HasExecutions,
    EM: libafl::events::EventFirer + UsesState<State = S>,
    Z: UsesState<State = S>,
{
    fn run_target(
        &mut self,
        _fuzzer: &mut Z,
        state: &mut S,
        _mgr: &mut EM,
        input: &BytesInput,
    ) -> Result<ExitKind, Error> {
        // Check campaign deadline before each execution.
        if let Some(dl) = self.deadline {
            if Instant::now() >= dl {
                eprintln!("[fuzzer] reached max_seconds deadline (fork+exec), exiting");
                std::process::exit(0);
            }
        }
        // One fuzz iteration = one input evaluated, even though we run it
        // through v1 and v2. libafl's own executors do this increment inside
        // run_target; our custom executors must do it too or the monitor
        // reports executions: 0 / exec/sec: 0.
        *state.executions_mut() += 1;

        // 1. Write input to temp file.
        let input_path = self.write_input(input.bytes())?;
        let input_str = input_path.to_string_lossy().into_owned();
        let fuzzer_pid = std::process::id();

        // 2. Resolve output paths / workdirs.
        let (v1_out, v2_out, v1_workdir, v2_workdir, v1_out_str, v2_out_str) =
            self.resolve_output_paths(fuzzer_pid)?;

        // 3. Zero v1 bitmap, run optional setup, then run v1.
        self.clear_v1_bitmap();
        let v1_args   = self.cfg.target.v1_args.clone();
        let v1_bin    = self.cfg.target.v1_bin.clone();
        let v1_shm_id = self.v1_shmem_id.clone();
        let r1 = match &self.cfg.target.v1_setup_args {
            Some(setup_args) => {
                let setup = self.run_one(&v1_bin, setup_args, v1_workdir.clone(), &input_str, "", &v1_shm_id)?;
                if setup.is_signaled || setup.exit_code != Some(0) {
                    // NOTE: stderr-content divergence was retired, so setup.stderr
                    // is always empty now; this diagnostic prints exit/signal only.
                    eprintln!("[setup] v1 failed (exit={:?} signal={}), skipping main run\n[setup] v1 stderr: {}",
                        setup.exit_code, setup.is_signaled,
                        String::from_utf8_lossy(&setup.stderr));
                    setup
                } else {
                    self.run_one(&v1_bin, &v1_args, v1_workdir.clone(), &input_str, &v1_out_str, &v1_shm_id)?
                }
            }
            None => self.run_one(&v1_bin, &v1_args, v1_workdir.clone(), &input_str, &v1_out_str, &v1_shm_id)?,
        };

        // 4. Zero v2 bitmap, run optional setup, then run v2.
        self.clear_v2_bitmap();
        let v2_args   = self.cfg.target.v2_args.clone();
        let v2_bin    = self.cfg.target.v2_bin.clone();
        let v2_shm_id = self.v2_shmem_id.clone();
        let r2 = match &self.cfg.target.v2_setup_args {
            Some(setup_args) => {
                let setup = self.run_one(&v2_bin, setup_args, v2_workdir.clone(), &input_str, "", &v2_shm_id)?;
                if setup.is_signaled || setup.exit_code != Some(0) {
                    // NOTE: stderr-content divergence was retired, so setup.stderr
                    // is always empty now; this diagnostic prints exit/signal only.
                    eprintln!("[setup] v2 failed (exit={:?} signal={}), skipping main run\n[setup] v2 stderr: {}",
                        setup.exit_code, setup.is_signaled,
                        String::from_utf8_lossy(&setup.stderr));
                    setup
                } else {
                    self.run_one(&v2_bin, &v2_args, v2_workdir.clone(), &input_str, &v2_out_str, &v2_shm_id)?
                }
            }
            None => self.run_one(&v2_bin, &v2_args, v2_workdir.clone(), &input_str, &v2_out_str, &v2_shm_id)?,
        };

        // 5b. Read patch-marker bytes from each version's bitmap BEFORE doing
        //     anything else with the observer. Bitmaps stay set until the next
        //     iteration's clear, but reading here is unambiguous.
        let v1_marker_bytes = self.read_markers(self.v1_bitmap_ptr);
        let v2_marker_bytes = self.read_markers(self.v2_bitmap_ptr);
        let patch_reached_v1 = crate::config::combine_marker_bytes(
            self.cfg.gate.mode.clone(), &v1_marker_bytes,
        );
        let patch_reached_v2 = crate::config::combine_marker_bytes(
            self.cfg.gate.mode.clone(), &v2_marker_bytes,
        );

        // 6. Cond4: compare output files/dirs and/or stdout.
        let file_output_differs = match (&v1_out, &v2_out) {
            (Some(a), Some(b)) => self.comparer.outputs_differ(a, b),
            _ => false,
        };
        let stdout_differs = if self.cfg.output.compare_stdout {
            r1.stdout != r2.stdout
        } else {
            false
        };
        let output_differs = file_output_differs || stdout_differs;

        dfw_dbg!(
            "exec(fe) input_len={} v1[exit={:?} sig={} stdout_len={} markers={:?}] v2[exit={:?} sig={} stdout_len={} markers={:?}] gate_v1={} gate_v2={} output_differs={}",
            input.bytes().len(),
            r1.exit_code, r1.is_signaled, r1.stdout.len(), v1_marker_bytes,
            r2.exit_code, r2.is_signaled, r2.stdout.len(), v2_marker_bytes,
            patch_reached_v1, patch_reached_v2, output_differs,
        );

        // 6b. Coverage snapshot: only when forced (seed baseline) or this looks
        // like a savable finding. Reading the full bitmap is a scan we don't
        // want on every non-finding iteration.
        let gate = patch_reached_v1 || patch_reached_v2;
        let divergence_signal = r1.is_signaled || r2.is_signaled
            || r1.exit_code != r2.exit_code || output_differs;
        if self.force_coverage || (gate && divergence_signal) {
            let v1_bm = unsafe {
                std::slice::from_raw_parts(self.v1_bitmap_ptr, self.bitmap_len)
            };
            let v2_bm = unsafe {
                std::slice::from_raw_parts(self.v2_bitmap_ptr, self.bitmap_len)
            };
            let v1_edges = crate::cov_dump::extract_edges(v1_bm);
            let v2_edges = crate::cov_dump::extract_edges(v2_bm);
            if let Some(obs) = self.observers.match_name_mut::<DiffObserver>("diff") {
                obs.v1_coverage = Some(v1_edges);
                obs.v2_coverage = Some(v2_edges);
            }
        }

        // 7. Store results in DiffObserver.
        if let Some(obs) = self.observers.match_name_mut::<DiffObserver>("diff") {
            obs.v1 = Some(r1);
            obs.v2 = Some(r2);
            obs.output_differs = output_differs;
            obs.patch_reached_v1 = patch_reached_v1;
            obs.patch_reached_v2 = patch_reached_v2;
        }

        // 8. Clean up temp files / output dirs.
        let _ = fs::remove_file(&input_path);
        for p in [v1_out.as_ref(), v2_out.as_ref()].into_iter().flatten() {
            if p.is_file() { let _ = fs::remove_file(p); }
            else if p.is_dir() { let _ = fs::remove_dir_all(p); }
        }
        // Clean up workdirs
        for wd in [v1_workdir.as_ref(), v2_workdir.as_ref()].into_iter().flatten() {
            let _ = fs::remove_dir_all(wd);
        }

        Ok(ExitKind::Ok)
    }
}

extern crate libc;

#[cfg(test)]
mod tests {
    use super::*;
    use nix::unistd::{close, pipe, write};

    #[test]
    fn drain_pipe_reads_all_bytes() {
        let (read_fd, write_fd) = pipe().unwrap();
        let data = b"hello, pipe!";
        write(write_fd, data).unwrap();
        close(write_fd).unwrap(); // EOF

        let result = drain_pipe(read_fd, 1024);
        assert_eq!(result, data);
    }

    #[test]
    fn drain_pipe_respects_limit() {
        let (read_fd, write_fd) = pipe().unwrap();
        let data = vec![0xABu8; 1000];
        write(write_fd, &data).unwrap();
        close(write_fd).unwrap();

        let result = drain_pipe(read_fd, 50);
        assert_eq!(result.len(), 50);
        assert!(result.iter().all(|&b| b == 0xAB));
    }

    #[test]
    fn drain_pipe_handles_empty() {
        let (read_fd, write_fd) = pipe().unwrap();
        close(write_fd).unwrap(); // immediate EOF

        let result = drain_pipe(read_fd, 1024);
        assert!(result.is_empty());
    }
}

//! DiffForkserverExecutor — forkserver mode
//!
//! Spawns two AFL++ forkservers (one per binary version) at construction and
//! performs the AFL handshake.  On each `run_target`: overwrite a fixed input
//! file, send "go", read grandchild PID + status (with timeout), read patch
//! marker bytes and file/dir outputs, and populate `DiffObserver`.
//!
//! ## stdout capture
//! When the target was built with the modified AFL runtime (advertises
//! `FS_OPT_STDOUT` in the handshake) AND the config wants stdout capture
//! (`compare_stdout = true` or a stdout predicate), the forkserver creates a
//! fresh pipe per grandchild, captures the bytes on its side, and forwards a
//! `[u32 len][len bytes]` payload to the fuzzer right after the wait-status
//! word on every iteration. Stderr is never captured.
//!
//! If the config wants capture but the target's AFL runtime does NOT advertise
//! `FS_OPT_STDOUT`, the handshake errors out with a precise message asking the
//! user to rebuild the target with the modified `afl-clang-fast`. For configs
//! that don't ask for capture, the runtime skips the pipe dance entirely.

use crate::config::{CveConfig, OutputComparison, expand_args, expand_workdir};
use crate::observer::DiffObserver;
use dfw_common::divergence::ProcessResult;
use libafl::{
    Error,
    executors::{Executor, ExitKind, HasObservers, forkserver::Forkserver},
    inputs::{BytesInput, HasMutatorBytes, UsesInput},
    observers::{ObserversTuple, UsesObservers},
    state::{HasExecutions, State, UsesState},
};
use libafl_bolts::{
    Named,
    tuples::{MatchName, RefIndexable},
};
use std::{
    borrow::Cow,
    fs,
    marker::PhantomData,
    os::unix::io::RawFd,
    path::{Path, PathBuf},
    time::Instant,
};

extern crate libc;

// AFL++ FS_NEW_VERSION forkserver protocol option bits (mirror of the private
// constants in libafl 0.13.2 forkserver.rs ~52-61). The status word returned
// after the XOR reply carries these as a bitmask, each of which may add
// follow-up words to the handshake stream.
const FS_NEW_ERROR: i32 = 0xeffe0000_u32 as i32;
const FS_NEW_VERSION_MIN: u32 = 1;
const FS_NEW_VERSION_MAX: u32 = 1;
const FS_NEW_OPT_MAPSIZE: i32 = 1_i32;
const FS_NEW_OPT_SHDMEM_FUZZ: i32 = 2_i32;
const FS_NEW_OPT_AUTODICT: i32 = 0x00000800_i32;
const FS_NEW_VERSION_BASE: i32 = 0x4146_4c00; // "AFL\0" — new-model forkserver version word base
const AUTOTOKENS_SIZE_MAX: i32 = 0xffffff; // upper bound on autotokens payload (matches libafl)

// AFL++ option bits used by the modified runtime's old-protocol-style handshake.
// FS_OPT_ENABLED is required in the confirmation word for the runtime to honor
// any other option bits set alongside it.
//
// FS_OPT_STDOUT must live OUTSIDE the FS_OPT_SET_MAPSIZE encoding range
// (0x00fffffe, bits 1-23): the runtime ORs the encoded map size into the same
// status word, so any bit in 1..23 would be falsely set as a side effect of
// realistic map sizes. Bit 26 (0x04000000) is outside that range and not used
// as an individual flag by upstream AFL. Must match
// AFLplusplus/include/types.h FS_OPT_STDOUT.
const FS_OPT_ENABLED: i32 = 0x80000001_u32 as i32;
const FS_OPT_STDOUT:  i32 = 0x04000000_i32;

// Hard cap on per-iteration stdout payload from the runtime. Matches the
// runtime's DF_STDOUT_CAP (see AFLplusplus/include/types.h). The fuzzer also
// truncates further to `target.stdout_buf_bytes` in memory.
const DFW_STDOUT_CAP: u32 = 1u32 << 20;

pub struct DiffForkserverExecutor<'cfg, OT, S> {
    cfg: &'cfg CveConfig,
    observers: OT,
    v1_bitmap_ptr: *mut u8,
    v2_bitmap_ptr: *mut u8,
    bitmap_len: usize,
    v1_forkserver: Forkserver,
    v2_forkserver: Forkserver,
    v1_input_path: PathBuf,
    v2_input_path: PathBuf,
    /// Set during handshake: did both forkservers negotiate FS_OPT_STDOUT?
    /// When true, each `run_one_forkserver` reads a [u32 len][len bytes] payload
    /// after the wait-status word and stores the bytes in `ProcessResult.stdout`.
    stdout_capture_enabled: bool,
    v1_output_path: Option<PathBuf>,
    v2_output_path: Option<PathBuf>,
    v1_workdir: Option<PathBuf>,
    v2_workdir: Option<PathBuf>,
    comparer: Box<dyn crate::output_diff::OutputComparer>,
    #[allow(dead_code)]
    tmp_dir: PathBuf,
    deadline: Option<Instant>,
    /// When true, snapshot v1/v2 edge sets into the observer on EVERY run
    /// (seed-baseline pass). When false, only on candidate-finding iterations.
    force_coverage: bool,
    _phantom: PhantomData<S>,
}

// Safety: *mut u8 is not Send by default; executor is only ever used on one thread.
unsafe impl<'cfg, OT: Send, S: Send> Send for DiffForkserverExecutor<'cfg, OT, S> {}

/// Pure decision function for the AFL forkserver handshake reply.
///
/// Given the 4-byte status word the runtime sent and whether the fuzzer config
/// wants stdout capture, decide what 4-byte reply to write and whether capture
/// will be negotiated. Returns `(reply, capture_negotiated)` or an Error if
/// the runtime reported an error sentinel or the config is incompatible.
///
/// Decision table:
/// - `(version_status & FS_NEW_ERROR) == FS_NEW_ERROR` → Err (runtime error)
/// - FS_NEW_VERSION-style status (has FS_NEW_VERSION_BASE prefix) → reply
///   with the canonical XOR (`status ^ 0xffffffff`). Capture is unsupported
///   in this protocol path; if `want_capture` was set, return Err.
/// - Old-protocol status (FS_OPT_* bits) AND advertises FS_OPT_STDOUT AND
///   want_capture → reply `FS_OPT_ENABLED | FS_OPT_STDOUT` to ask the runtime
///   to turn on per-iteration capture; capture_negotiated = true.
/// - Old-protocol status that does NOT advertise FS_OPT_STDOUT AND want_capture
///   → Err with a precise message asking the user to rebuild with the modified
///   afl-clang-fast.
/// - Old-protocol status, want_capture = false → reply `0` ("no options
///   requested"); capture_negotiated = false.
fn decide_handshake_reply(version_status: i32, want_capture: bool) -> Result<(i32, bool), Error> {
    if (version_status & FS_NEW_ERROR) == FS_NEW_ERROR {
        return Err(Error::unknown(format!(
            "forkserver handshake: forkserver reported error (status {:#x})",
            version_status & 0x0000ffff
        )));
    }

    let is_new_version =
        (FS_NEW_VERSION_BASE..=(FS_NEW_VERSION_BASE | 0xff)).contains(&version_status);

    if is_new_version {
        // FS_NEW_VERSION protocol path: capture (FS_OPT_STDOUT) is only carried
        // by the old-protocol-style status, so we can't enable it here.
        if want_capture {
            return Err(Error::illegal_state(
                "config wants stdout capture but the target's AFL runtime used the \
                 FS_NEW_VERSION handshake (no FS_OPT_STDOUT advertisement); rebuild \
                 the target with the modified afl-clang-fast (FS_OPT_STDOUT-aware \
                 runtime)".to_string(),
            ));
        }
        let xored = (version_status as u32 ^ 0xffffffff) as i32;
        return Ok((xored, false));
    }

    // Old-protocol status: option bits are in the status word itself. The
    // modified runtime always pairs `FS_OPT_STDOUT` with `FS_OPT_ENABLED`
    // (see __afl_start_forkserver: `if (status_for_fsrv) status_for_fsrv |=
    // FS_OPT_ENABLED ...`), so checking just the STDOUT bit is sufficient
    // here. A malformed runtime that set STDOUT without ENABLED would also
    // fail the runtime's own confirmation check on the reply, so we'd
    // resync via the next iteration's handshake-completion error.
    let advertises_stdout = (version_status & FS_OPT_STDOUT) != 0;

    if want_capture && !advertises_stdout {
        return Err(Error::illegal_state(
            "config wants stdout capture but the target's AFL runtime did not \
             advertise FS_OPT_STDOUT; rebuild the target with the modified \
             afl-clang-fast (FS_OPT_STDOUT-aware runtime)".to_string(),
        ));
    }

    if want_capture {
        // Ask the runtime to enable per-iteration capture for the rest of the run.
        Ok((FS_OPT_ENABLED | FS_OPT_STDOUT, true))
    } else {
        // Old-protocol: write 0 ("no options requested"). The modified runtime
        // gates its `already_read_first` shortcut on its own FS_OPT_STDOUT
        // advertisement, so it does NOT treat this reply as iter-0 go — it
        // blocks on the explicit `write_ctl(0)` we send at the start of every
        // run_one_forkserver call. This is the race-condition fix.
        Ok((0, false))
    }
}

/// Perform the AFL++ forkserver handshake on a freshly-spawned `Forkserver`.
/// Returns whether stdout capture was negotiated (so the caller can wire up
/// per-iteration payload reads in `run_one_forkserver`).
///
/// Wraps `decide_handshake_reply` with the IO around it (read the status word,
/// validate version range for new-protocol, write the reply, consume any
/// FS_NEW_VERSION post-reply data).
fn forkserver_handshake(fs: &mut Forkserver, want_capture: bool) -> Result<bool, Error> {
    // 1. Read the status word.
    let (rlen, version_status) = fs.read_st()?;
    if rlen != 4 {
        return Err(Error::unknown(format!(
            "forkserver handshake: short hello read ({rlen} bytes)"
        )));
    }

    // 2. Decide what to reply (pure).
    let (reply, capture_negotiated) = decide_handshake_reply(version_status, want_capture)?;

    // 3. Validate FS_NEW_VERSION subrange when applicable.
    let is_new_version =
        (FS_NEW_VERSION_BASE..=(FS_NEW_VERSION_BASE | 0xff)).contains(&version_status);
    if is_new_version {
        let version: u32 = version_status as u32 - FS_NEW_VERSION_BASE as u32;
        match version {
            0 => {
                return Err(Error::unknown(
                    "forkserver handshake: version unassigned, recompile target".to_string(),
                ));
            }
            FS_NEW_VERSION_MIN..=FS_NEW_VERSION_MAX => { /* supported */ }
            _ => {
                return Err(Error::unknown(
                    "forkserver handshake: unsupported forkserver version, recompile target"
                        .to_string(),
                ));
            }
        }
    }

    // 4. Write the reply.
    let slen = fs.write_ctl(reply)?;
    if slen != 4 {
        return Err(Error::unknown(
            "forkserver handshake: short reply write".to_string(),
        ));
    }

    if !is_new_version {
        // Old-style handshake: the runtime's confirmation-read consumed our
        // reply and is now in the main loop. No further handshake IO.
        return Ok(capture_negotiated);
    }

    // 5. FS_NEW_VERSION post-reply: status word + extras + final echo.

    let (rlen2, status) = fs.read_st()?;
    if rlen2 != 4 {
        return Err(Error::unknown(
            "forkserver handshake: short status read".to_string(),
        ));
    }

    // 5a. MAPSIZE option → consume the map-size word. We use a fixed,
    // env-provided map size (AFL_MAP_SIZE), so we read-and-discard it.
    if status & FS_NEW_OPT_MAPSIZE == FS_NEW_OPT_MAPSIZE {
        let (rlen_ms, _map_size) = fs.read_st()?;
        if rlen_ms != 4 {
            return Err(Error::unknown(
                "forkserver handshake: failed to read map size".to_string(),
            ));
        }
    }

    // 5b. SHDMEM_FUZZ: we never prepare a shmem testcase (use_stdin=false, file
    // input), so the target should not request it. If it does, the target was
    // built for a mode we don't support.
    if status & FS_NEW_OPT_SHDMEM_FUZZ != 0 {
        return Err(Error::unknown(
            "forkserver handshake: target requested shmem-input fuzzing, unsupported".to_string(),
        ));
    }

    // 5c. AUTODICT option → consume size word + that many dict bytes (discarded;
    // we do not use autotokens).
    if status & FS_NEW_OPT_AUTODICT != 0 {
        let (rlen_ad, autotokens_size) = fs.read_st()?;
        if rlen_ad != 4 {
            return Err(Error::unknown(
                "forkserver handshake: failed to read autotokens size".to_string(),
            ));
        }
        if !(2..=AUTOTOKENS_SIZE_MAX).contains(&autotokens_size) {
            return Err(Error::illegal_state(format!(
                "forkserver handshake: autotokens size {autotokens_size} out of range (2..={AUTOTOKENS_SIZE_MAX})"
            )));
        }
        let (rlen_buf, _buf) = fs.read_st_size(autotokens_size as usize)?;
        if rlen_buf != autotokens_size as usize {
            return Err(Error::unknown(
                "forkserver handshake: failed to drain autotokens".to_string(),
            ));
        }
    }

    // 6. Final echo word — must equal the version word, confirming sync.
    let (rlen3, aflx) = fs.read_st()?;
    if rlen3 != 4 {
        return Err(Error::unknown(
            "forkserver handshake: short final echo read".to_string(),
        ));
    }
    if aflx != version_status {
        return Err(Error::unknown(format!(
            "forkserver handshake: echo mismatch ({version_status:#x} => {aflx:#x})"
        )));
    }

    Ok(capture_negotiated)
}

impl<'cfg, OT, S> DiffForkserverExecutor<'cfg, OT, S> {
    /// # Safety
    /// `v1_bitmap_ptr`/`v2_bitmap_ptr` must point to valid `bitmap_len`-byte
    /// allocations that outlive this executor.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn new(
        cfg: &'cfg CveConfig,
        observers: OT,
        v1_bitmap_ptr: *mut u8,
        v1_shmem_id: String,
        v2_bitmap_ptr: *mut u8,
        v2_shmem_id: String,
        bitmap_len: usize,
        comparer: Box<dyn crate::output_diff::OutputComparer>,
        tmp_dir: PathBuf,
        deadline: Option<Instant>,
    ) -> Result<Self, Error> {
        use std::ffi::OsString;
        let pid = std::process::id();
        let ext = if cfg.corpus.file_extension.is_empty() {
            "bin"
        } else {
            cfg.corpus.file_extension.as_str()
        };

        let v1_input_path = tmp_dir.join(format!("dfw_v1_input_{pid}.{ext}"));
        let v2_input_path = tmp_dir.join(format!("dfw_v2_input_{pid}.{ext}"));
        fs::write(&v1_input_path, b"").map_err(|e| Error::illegal_state(format!("v1 input: {e}")))?;
        fs::write(&v2_input_path, b"").map_err(|e| Error::illegal_state(format!("v2 input: {e}")))?;

        let v1_workdir = cfg.target.v1_workdir.as_deref().map(|t| expand_workdir(t, pid));
        let v2_workdir = cfg.target.v2_workdir.as_deref().map(|t| expand_workdir(t, pid));

        // Output-path reconciliation — mirror DiffProcessExecutor::resolve_output_paths.
        // Crucially, for `Dir` WITH workdirs, the output path to compare IS the
        // workdir (the target writes its dir output into cwd=workdir), NOT a
        // separate tmp dir. These are fixed per-fuzzer (resolved once here).
        let (v1_output_path, v2_output_path) = match cfg.output.comparison {
            OutputComparison::None => (None, None),
            OutputComparison::File => {
                let oe = &cfg.output.file_extension;
                (
                    Some(tmp_dir.join(format!("dfw_v1_out_{pid}.{oe}"))),
                    Some(tmp_dir.join(format!("dfw_v2_out_{pid}.{oe}"))),
                )
            }
            OutputComparison::Dir => match (v1_workdir.as_ref(), v2_workdir.as_ref()) {
                (Some(wd1), Some(wd2)) => (Some(wd1.clone()), Some(wd2.clone())),
                _ => (
                    Some(tmp_dir.join(format!("dfw_v1_out_{pid}"))),
                    Some(tmp_dir.join(format!("dfw_v2_out_{pid}"))),
                ),
            },
        };

        let v1_out_str = v1_output_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let v2_out_str = v2_output_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let v1_args = expand_args(&cfg.target.v1_args, &v1_input_path.to_string_lossy(), pid, &v1_out_str);
        let v2_args = expand_args(&cfg.target.v2_args, &v2_input_path.to_string_lossy(), pid, &v2_out_str);
        let v1_args_os: Vec<OsString> = v1_args.iter().map(OsString::from).collect();
        let v2_args_os: Vec<OsString> = v2_args.iter().map(OsString::from).collect();

        // Unlike DiffProcessExecutor, the AFL shmem ids are baked into each
        // forkserver's env (`__AFL_SHM_ID`) at spawn time, so we don't store them
        // as struct fields — the forkserver process persists for the campaign.
        //
        // AFL_NO_SNAPSHOT forces the runtime to take the regular forkserver path
        // (`__afl_start_forkserver`) instead of the snapshot path
        // (`__afl_start_snapshots`). The modified runtime's stdout-capture
        // additions live only on the regular path, so we want the regular path
        // always — for both capture and non-capture configs.
        let mk_envs = |shm: &str| {
            vec![
                (OsString::from("AFL_MAP_SIZE"), OsString::from(bitmap_len.to_string())),
                (OsString::from("ASAN_OPTIONS"), OsString::from(&cfg.target.asan_options)),
                (OsString::from("DFW_FUZZER_PID"), OsString::from(pid.to_string())),
                (OsString::from("__AFL_SHM_ID"), OsString::from(shm)),
                (OsString::from("AFL_NO_SNAPSHOT"), OsString::from("1")),
            ]
        };

        let v1_fd = nix::fcntl::open(
            &v1_input_path,
            nix::fcntl::OFlag::O_RDONLY,
            nix::sys::stat::Mode::empty(),
        )
        .map_err(|e| Error::illegal_state(format!("open v1 input: {e}")))?;
        let v2_fd = nix::fcntl::open(
            &v2_input_path,
            nix::fcntl::OFlag::O_RDONLY,
            nix::sys::stat::Mode::empty(),
        )
        .map_err(|e| Error::illegal_state(format!("open v2 input: {e}")))?;

        // Spawn each forkserver with cwd set to its workdir. Done sequentially:
        // set up v1's cwd, spawn v1, restore cwd; then v2.
        let mut v1_forkserver = spawn_forkserver(
            OsString::from(&cfg.target.v1_bin),
            v1_args_os,
            mk_envs(&v1_shmem_id),
            v1_fd,
            v1_workdir.as_deref(),
        )?;
        let mut v2_forkserver = spawn_forkserver(
            OsString::from(&cfg.target.v2_bin),
            v2_args_os,
            mk_envs(&v2_shmem_id),
            v2_fd,
            v2_workdir.as_deref(),
        )?;
        // Negotiate stdout capture once per forkserver. Both must agree;
        // otherwise something is wrong (mismatched binaries).
        let want_capture = cfg.needs_stdout_capture();
        let v1_capture = forkserver_handshake(&mut v1_forkserver, want_capture)?;
        let v2_capture = forkserver_handshake(&mut v2_forkserver, want_capture)?;
        if v1_capture != v2_capture {
            return Err(Error::illegal_state(format!(
                "forkserver handshake: v1 and v2 disagreed on stdout-capture negotiation \
                 (v1={v1_capture}, v2={v2_capture}); check that both targets were built \
                 with the same afl-clang-fast"
            )));
        }
        let stdout_capture_enabled = v1_capture;

        // Close the input fds passed to Forkserver::new. With use_stdin=false,
        // libafl never reads from or closes input_filefd (the target reads its
        // input via the {input} path argument), so these fds are unused here and
        // would otherwise leak. Safe to close now that both forkservers have been
        // spawned and handshaked.
        let _ = nix::unistd::close(v1_fd);
        let _ = nix::unistd::close(v2_fd);

        Ok(Self {
            cfg,
            observers,
            v1_bitmap_ptr,
            v2_bitmap_ptr,
            bitmap_len,
            v1_forkserver,
            v2_forkserver,
            v1_input_path,
            v2_input_path,
            stdout_capture_enabled,
            v1_output_path,
            v2_output_path,
            v1_workdir,
            v2_workdir,
            comparer,
            tmp_dir,
            deadline,
            force_coverage: false,
            _phantom: PhantomData,
        })
    }

    /// Force per-run coverage capture into the observer (seed-baseline pass).
    /// When off, capture is conditional on a candidate finding.
    pub fn set_force_coverage(&mut self, on: bool) {
        self.force_coverage = on;
    }
}

/// Spawn one forkserver with cwd set to `workdir`. The forkserver inherits
/// the cwd at fork time, so we `chdir` into the (created) workdir before
/// `Forkserver::new` and restore the fuzzer's cwd afterward. The target's
/// stdout and stderr go to `/dev/null` because `debug_output=false` makes
/// libafl spawn the forkserver with `Stdio::null()` (see the module doc).
fn spawn_forkserver(
    bin: std::ffi::OsString,
    args: Vec<std::ffi::OsString>,
    envs: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    input_fd: RawFd,
    workdir: Option<&Path>,
) -> Result<Forkserver, Error> {
    // Save the fuzzer's cwd so we can restore it after spawn.
    let saved_cwd = workdir
        .map(|_| std::env::current_dir())
        .transpose()
        .map_err(|e| Error::illegal_state(format!("getcwd: {e}")))?;

    // chdir into the (created) workdir so cwd is inherited by the forkserver.
    if let Some(wd) = workdir {
        fs::create_dir_all(wd).map_err(|e| Error::illegal_state(format!("mkdir workdir: {e}")))?;
        std::env::set_current_dir(wd)
            .map_err(|e| Error::illegal_state(format!("chdir workdir: {e}")))?;
    }

    // debug_output=false => Stdio::null() => target stdout/stderr → /dev/null.
    let spawn_result = Forkserver::new(
        bin,
        args,
        envs,
        input_fd,
        false, // use_stdin
        0,     // memlimit
        false, // is_persistent
        false, // is_deferred_frksrv
        false, // debug_output
    );

    // Restore fuzzer cwd regardless of spawn success.
    if let Some(cwd) = saved_cwd {
        let _ = std::env::set_current_dir(cwd);
    }

    spawn_result
}

impl<'cfg, OT, S> DiffForkserverExecutor<'cfg, OT, S> {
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

    fn read_markers(&self, bitmap_ptr: *const u8) -> Vec<u8> {
        let n = self.cfg.gate.n_markers();
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let offset = self.bitmap_len.saturating_sub(1 + i);
            unsafe {
                out.push(*bitmap_ptr.add(offset));
            }
        }
        out
    }

    /// Send "go" to one forkserver, read grandchild PID + wait-status with
    /// timeout. When stdout capture was negotiated at handshake time, also
    /// read the trailing `[u32 len][len bytes]` payload that the modified AFL
    /// runtime appends after the status word on every iteration. Stderr is
    /// never captured, so `ProcessResult.stderr` is always empty.
    ///
    /// On timeout we SIGKILL the grandchild and reap its status word; the
    /// runtime still sends the `[len][bytes]` pair on the timeout path, so
    /// we read it then too to keep the per-iteration framing in sync.
    fn run_one_forkserver(&mut self, is_v1: bool) -> Result<ProcessResult, Error> {
        // libafl 0.13.2's `read_st_timed` expects a `TimeSpec` from nix 0.29,
        // which differs from the project's nix 0.27 type. Use the aliased crate.
        use nix_libafl::sys::time::{TimeSpec, TimeValLike};
        let timeout = TimeSpec::milliseconds(self.cfg.target.timeout_ms as i64);
        // Recovery budget for post-status reads (status reap after SIGKILL,
        // captured-len, and the variable-length stdout payload). Generous so a
        // legitimate slow runtime drain isn't cut off, but bounded so a wedged
        // runtime can't hang the campaign past `max_seconds`. 2× target.timeout_ms.
        let recovery_ms = self.cfg.target.timeout_ms.saturating_mul(2);
        let recovery_ts = TimeSpec::milliseconds(recovery_ms as i64);

        // Copy non-`fs` reads off self before the &mut borrow below.
        let capture = self.stdout_capture_enabled;
        let stdout_buf_cap = self.cfg.target.stdout_buf_bytes;
        let fs = if is_v1 {
            &mut self.v1_forkserver
        } else {
            &mut self.v2_forkserver
        };

        fs.write_ctl(0)?; // "go"
        let (_plen, pid) = fs.read_st()?; // grandchild PID
        let (is_signaled, exit_code, signal_num) = match fs.read_st_timed(&timeout)? {
            Some(status) => (
                libc::WIFSIGNALED(status),
                if libc::WIFEXITED(status) {
                    Some(libc::WEXITSTATUS(status))
                } else {
                    None
                },
                if libc::WIFSIGNALED(status) {
                    Some(libc::WTERMSIG(status))
                } else {
                    None
                },
            ),
            None => {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGKILL,
                );
                // The runtime still has to drain its stdout pipe and write the
                // wait-status word before we can read it. Bound that wait: if a
                // subprocess inherited and kept the pipe write end open, drain
                // would block forever and we'd hang past `max_seconds`.
                if fs.read_st_timed(&recovery_ts)?.is_none() {
                    return Err(Error::illegal_state(format!(
                        "forkserver did not send status word within {recovery_ms}ms of SIGKILL; \
                         runtime likely stuck draining stdout (subprocess inheriting pipe?)"
                    )));
                }
                (true, None, Some(9))
            }
        };

        // When stdout capture was negotiated, the runtime ALWAYS sends a
        // [u32 len][len bytes] payload after the status word — including on
        // SIGKILL/timeout paths. Reading it unconditionally keeps the per-
        // iteration framing in sync.
        let stdout = if capture {
            // Bound the length read too: same reasoning as the post-SIGKILL
            // recovery above. By here the runtime has written the status word,
            // so a hang on len is unusual but cheap to guard against.
            let len_signed = match fs.read_st_timed(&recovery_ts)? {
                Some(v) => v,
                None => {
                    return Err(Error::illegal_state(format!(
                        "forkserver did not send captured-len within {recovery_ms}ms"
                    )));
                }
            };
            if len_signed < 0 || (len_signed as u32) > DFW_STDOUT_CAP {
                return Err(Error::illegal_state(format!(
                    "forkserver sent invalid stdout length: {len_signed} (cap = 1 MiB)"
                )));
            }
            let len = len_signed as usize;
            if len > 0 {
                // The runtime's payload may straddle multiple pipe-buffer fills
                // when len exceeds the kernel pipe capacity (often 64 KiB), so
                // a single read_st_size() short-reads. Loop until we have all
                // `len` bytes or the writer disappears (got == 0 = EOF).
                //
                // Wall-clock deadline guards against partial-progress hangs
                // (kernel keeps returning small chunks indefinitely). A single
                // blocking read is still uninterruptible without access to the
                // underlying fd, which libafl 0.13.2's Forkserver does not
                // expose; this catches between-iteration stalls.
                let payload_deadline = std::time::Instant::now()
                    + std::time::Duration::from_millis(recovery_ms);
                let mut bytes = Vec::with_capacity(len);
                while bytes.len() < len {
                    if std::time::Instant::now() >= payload_deadline {
                        return Err(Error::illegal_state(format!(
                            "stdout payload read stalled: got {} of {len} bytes \
                             after {recovery_ms}ms; runtime may be wedged",
                            bytes.len()
                        )));
                    }
                    let remaining = len - bytes.len();
                    let (got, chunk) = fs.read_st_size(remaining)?;
                    if got == 0 {
                        return Err(Error::illegal_state(format!(
                            "forkserver sent short stdout payload ({} of {len}); \
                             runtime likely died mid-write",
                            bytes.len()
                        )));
                    }
                    bytes.extend_from_slice(&chunk[..got]);
                }
                bytes.truncate(stdout_buf_cap);
                bytes
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        Ok(ProcessResult {
            is_signaled,
            exit_code,
            signal_num,
            stdout,
            stderr: Vec::new(),
        })
    }

    fn prepare_workdir(wd: &Option<PathBuf>) {
        if let Some(d) = wd {
            let _ = fs::create_dir_all(d);
        }
    }

    fn prepare_output_dir(p: &Option<PathBuf>, is_dir: bool) {
        if let (Some(p), true) = (p, is_dir) {
            let _ = fs::create_dir_all(p);
        }
    }

    /// Remove the entries inside `dir` but keep `dir` itself. Used to reset the
    /// workdir / dir-output between iterations WITHOUT replacing its inode: the
    /// forkserver's cwd points at this directory, so a `remove_dir_all`+
    /// `create_dir_all` would orphan the forkserver's cwd onto a deleted inode and
    /// break relative-path output. Clearing contents keeps the inode stable.
    fn clear_dir_contents(dir: &Path) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    let _ = fs::remove_dir_all(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
}

// ── DiffExecutor enum ─────────────────────────────────────────────────────────

/// Runtime-selected executor: forkserver (default) or fork+exec (fallback for
/// setup_args configs). Wraps both behind one `Executor` impl so `StdFuzzer`
/// stays monomorphic.
pub enum DiffExecutor<'cfg, OT, S> {
    Process(crate::executor::DiffProcessExecutor<'cfg, OT, S>),
    Forkserver(DiffForkserverExecutor<'cfg, OT, S>),
}

unsafe impl<'cfg, OT: Send, S: Send> Send for DiffExecutor<'cfg, OT, S> {}

impl<'cfg, OT, S> DiffExecutor<'cfg, OT, S> {
    /// Forward force-coverage to whichever inner executor is active.
    pub fn set_force_coverage(&mut self, on: bool) {
        match self {
            Self::Process(e) => e.set_force_coverage(on),
            Self::Forkserver(e) => e.set_force_coverage(on),
        }
    }
}

impl<'cfg, OT, S> Named for DiffExecutor<'cfg, OT, S> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("DiffExecutor");
        &NAME
    }
}
impl<'cfg, OT, S> UsesState for DiffExecutor<'cfg, OT, S>
where S: State + UsesInput<Input = BytesInput> { type State = S; }
impl<'cfg, OT, S> UsesObservers for DiffExecutor<'cfg, OT, S>
where OT: ObserversTuple<S>, S: State + UsesInput<Input = BytesInput> { type Observers = OT; }
impl<'cfg, OT, S> HasObservers for DiffExecutor<'cfg, OT, S>
where OT: ObserversTuple<S>, S: State + UsesInput<Input = BytesInput> {
    fn observers(&self) -> RefIndexable<&OT, OT> {
        match self { Self::Process(e) => e.observers(), Self::Forkserver(e) => e.observers() }
    }
    fn observers_mut(&mut self) -> RefIndexable<&mut OT, OT> {
        match self { Self::Process(e) => e.observers_mut(), Self::Forkserver(e) => e.observers_mut() }
    }
}
#[allow(deprecated)]
impl<'cfg, OT, S, EM, Z> Executor<EM, Z> for DiffExecutor<'cfg, OT, S>
where
    OT: ObserversTuple<S> + MatchName,
    S: State + UsesInput<Input = BytesInput> + HasExecutions,
    EM: libafl::events::EventFirer + UsesState<State = S>,
    Z: UsesState<State = S>,
{
    fn run_target(&mut self, f: &mut Z, s: &mut S, m: &mut EM, input: &BytesInput)
        -> Result<ExitKind, Error> {
        match self {
            Self::Process(e) => e.run_target(f, s, m, input),
            Self::Forkserver(e) => e.run_target(f, s, m, input),
        }
    }
}

// ── LibAFL trait impls ────────────────────────────────────────────────────────

impl<'cfg, OT, S> Named for DiffForkserverExecutor<'cfg, OT, S> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("DiffForkserverExecutor");
        &NAME
    }
}

impl<'cfg, OT, S> UsesState for DiffForkserverExecutor<'cfg, OT, S>
where
    S: State + UsesInput<Input = BytesInput>,
{
    type State = S;
}

impl<'cfg, OT, S> UsesObservers for DiffForkserverExecutor<'cfg, OT, S>
where
    OT: ObserversTuple<S>,
    S: State + UsesInput<Input = BytesInput>,
{
    type Observers = OT;
}

impl<'cfg, OT, S> HasObservers for DiffForkserverExecutor<'cfg, OT, S>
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
impl<'cfg, OT, S, EM, Z> Executor<EM, Z> for DiffForkserverExecutor<'cfg, OT, S>
where
    OT: ObserversTuple<S> + MatchName,
    S: State + UsesInput<Input = BytesInput> + HasExecutions,
    EM: libafl::events::EventFirer + UsesState<State = S>,
    Z: UsesState<State = S>,
{
    fn run_target(
        &mut self,
        _f: &mut Z,
        s: &mut S,
        _m: &mut EM,
        input: &BytesInput,
    ) -> Result<ExitKind, Error> {
        if let Some(dl) = self.deadline {
            if Instant::now() >= dl {
                // Print before exit so log analysis can distinguish "campaign
                // deadline hit during an iteration" from "main loop noticed".
                eprintln!("[fuzzer] reached max_seconds deadline (forkserver), exiting");
                std::process::exit(0);
            }
        }
        // One fuzz iteration = one input evaluated (runs v1 + v2). See the
        // matching comment in DiffProcessExecutor::run_target.
        *s.executions_mut() += 1;
        let is_dir = self.cfg.output.comparison == OutputComparison::Dir;

        // ---- v1 ----
        fs::write(&self.v1_input_path, input.bytes())
            .map_err(|e| Error::illegal_state(format!("write v1 input: {e}")))?;
        self.clear_v1_bitmap();
        Self::prepare_workdir(&self.v1_workdir);
        Self::prepare_output_dir(&self.v1_output_path, is_dir);
        let r1 = self.run_one_forkserver(true)?;
        let v1_markers = self.read_markers(self.v1_bitmap_ptr);

        // ---- v2 ----
        fs::write(&self.v2_input_path, input.bytes())
            .map_err(|e| Error::illegal_state(format!("write v2 input: {e}")))?;
        self.clear_v2_bitmap();
        Self::prepare_workdir(&self.v2_workdir);
        Self::prepare_output_dir(&self.v2_output_path, is_dir);
        let r2 = self.run_one_forkserver(false)?;
        let v2_markers = self.read_markers(self.v2_bitmap_ptr);

        let patch_reached_v1 =
            crate::config::combine_marker_bytes(self.cfg.gate.mode.clone(), &v1_markers);
        let patch_reached_v2 =
            crate::config::combine_marker_bytes(self.cfg.gate.mode.clone(), &v2_markers);

        let file_output_differs = match (&self.v1_output_path, &self.v2_output_path) {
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
            "exec(fs) input_len={} v1[exit={:?} sig={:?} stdout_len={} markers={:?}] v2[exit={:?} sig={:?} stdout_len={} markers={:?}] gate_v1={} gate_v2={} output_differs={}",
            input.bytes().len(),
            r1.exit_code, r1.is_signaled, r1.stdout.len(), v1_markers,
            r2.exit_code, r2.is_signaled, r2.stdout.len(), v2_markers,
            patch_reached_v1, patch_reached_v2, output_differs,
        );

        // Coverage snapshot: only when forced (seed baseline) or this looks
        // like a savable finding. Scanning the full bitmap is work we don't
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

        if let Some(obs) = self.observers.match_name_mut::<DiffObserver>("diff") {
            obs.v1 = Some(r1);
            obs.v2 = Some(r2);
            obs.output_differs = output_differs;
            obs.patch_reached_v1 = patch_reached_v1;
            obs.patch_reached_v2 = patch_reached_v2;
        }

        // Cleanup. The forkserver's cwd is fixed to its workdir, so we must
        // NOT replace the workdir inode between iterations — clear its contents
        // instead. When the output path IS the workdir (Dir + workdir), clearing
        // the workdir contents already resets the output, so skip removing it.
        for (out, wd) in [
            (self.v1_output_path.as_ref(), self.v1_workdir.as_ref()),
            (self.v2_output_path.as_ref(), self.v2_workdir.as_ref()),
        ] {
            if let Some(p) = out {
                let is_workdir = wd == Some(p);
                if !is_workdir {
                    if p.is_file() {
                        let _ = fs::remove_file(p);
                    } else if p.is_dir() {
                        let _ = fs::remove_dir_all(p);
                    }
                }
            }
            if let Some(d) = wd {
                Self::clear_dir_contents(d);
            }
        }
        Ok(ExitKind::Ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── decide_handshake_reply ───────────────────────────────────────────────

    /// Build a typical old-protocol status word like the modified runtime sends:
    /// FS_OPT_ENABLED + FS_OPT_STDOUT + FS_OPT_MAPSIZE (with the map-size payload)
    /// + FS_OPT_NEWCMPLOG.
    fn modified_runtime_status(with_stdout: bool) -> i32 {
        let mut status = FS_OPT_ENABLED | 0x02000000_i32; // FS_OPT_NEWCMPLOG
        // FS_OPT_MAPSIZE bit + a sample map size of 65536.
        status |= 0x40000000_u32 as i32;
        status |= ((65536_i32 - 1) << 1) & 0x00fffffe_i32;
        if with_stdout {
            status |= FS_OPT_STDOUT;
        }
        status
    }

    #[test]
    fn handshake_reply_capture_enabled_when_advertised_and_wanted() {
        let status = modified_runtime_status(true);
        let (reply, negotiated) = decide_handshake_reply(status, true).unwrap();
        assert!(negotiated, "capture should be negotiated");
        assert_eq!(
            reply & (FS_OPT_ENABLED | FS_OPT_STDOUT),
            FS_OPT_ENABLED | FS_OPT_STDOUT,
            "reply must request capture via FS_OPT_ENABLED | FS_OPT_STDOUT"
        );
    }

    #[test]
    fn handshake_reply_errors_when_capture_wanted_but_not_advertised() {
        let status = modified_runtime_status(false); // stock-AFL-like status
        let err = decide_handshake_reply(status, true).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("FS_OPT_STDOUT") && msg.contains("rebuild"),
            "error should name FS_OPT_STDOUT and ask the user to rebuild; got: {msg}"
        );
    }

    #[test]
    fn handshake_reply_no_options_when_capture_not_wanted_old_protocol() {
        // Whether or not the runtime advertises FS_OPT_STDOUT, if the config
        // doesn't want capture, the reply is 0 ("no options requested") under
        // the old protocol.
        for advertise in [false, true] {
            let status = modified_runtime_status(advertise);
            let (reply, negotiated) = decide_handshake_reply(status, false).unwrap();
            assert!(!negotiated, "capture must not be negotiated when not wanted");
            assert_eq!(reply, 0, "reply should be 0 for no-options case (advertise={advertise})");
        }
    }

    #[test]
    fn handshake_reply_fs_new_version_xor_when_no_capture_wanted() {
        // FS_NEW_VERSION-style status (version=1 → 0x4146_4c01). Capture is
        // unsupported in this protocol, but if the config didn't ask for it we
        // just send the canonical XOR reply.
        let status = FS_NEW_VERSION_BASE | 1;
        let (reply, negotiated) = decide_handshake_reply(status, false).unwrap();
        assert!(!negotiated);
        assert_eq!(reply, (status as u32 ^ 0xffffffff) as i32);
    }

    #[test]
    fn handshake_reply_errors_on_fs_new_version_with_capture_wanted() {
        // FS_NEW_VERSION protocol can't carry FS_OPT_STDOUT in our scheme, so
        // wanting capture against a new-version runtime is a misconfiguration.
        let status = FS_NEW_VERSION_BASE | 1;
        let err = decide_handshake_reply(status, true).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("FS_OPT_STDOUT") && msg.contains("rebuild"),
            "error should name FS_OPT_STDOUT and ask the user to rebuild; got: {msg}"
        );
    }

    #[test]
    fn handshake_reply_errors_on_fs_new_error_sentinel() {
        // The runtime can signal an error by setting the FS_NEW_ERROR bits in
        // the status word. We surface this with a precise error.
        let status = FS_NEW_ERROR | 0x42;
        let err = decide_handshake_reply(status, false).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("forkserver reported error"),
            "error should mention 'forkserver reported error'; got: {msg}");
    }

    // ── existing tests ───────────────────────────────────────────────────────

    #[test]
    fn clear_dir_contents_keeps_dir_removes_entries() {
        let dir = std::env::temp_dir().join(format!("dfw_clear_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.txt"), b"x").unwrap();
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/b.txt"), b"y").unwrap();

        // Capture the dir's inode to prove it is NOT replaced (forkserver cwd stability)
        use std::os::unix::fs::MetadataExt;
        let ino_before = fs::metadata(&dir).unwrap().ino();

        DiffForkserverExecutor::<(), ()>::clear_dir_contents(&dir);

        assert!(dir.is_dir(), "dir itself must survive");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "contents removed");
        let ino_after = fs::metadata(&dir).unwrap().ino();
        assert_eq!(ino_before, ino_after, "dir inode must be unchanged");

        let _ = fs::remove_dir_all(&dir);
    }
}

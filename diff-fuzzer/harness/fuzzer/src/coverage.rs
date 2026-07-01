//! AFL++ shared-memory bitmap setup.
//!
//! Allocates a sysv shared-memory region, exports `__AFL_SHM_ID` so child
//! processes compiled with `afl-clang-fast` write their coverage edges into it.
//! After each pair of executions, the executor zeros the bitmap via the raw
//! pointer so the next run starts clean.

use anyhow::{Context, Result};
use libafl_bolts::shmem::{ShMem, ShMemId, ShMemProvider, StdShMemProvider};
use std::env;

pub const AFL_SHM_ENV_VAR: &str = "__AFL_SHM_ID";

/// Owned AFL++ coverage bitmap.  Derefs to [u8] via ShMem: DerefMut<Target=[u8]>.
pub struct AfllBitmap {
    shm: <StdShMemProvider as ShMemProvider>::ShMem,
}

impl AfllBitmap {
    /// Allocate a new bitmap of `map_size` bytes, export `__AFL_SHM_ID`.
    pub fn new(map_size: usize) -> Result<Self> {
        let mut provider = StdShMemProvider::new()
            .context("failed to create StdShMemProvider")?;
        let shm = provider
            .new_shmem(map_size)
            .context("failed to allocate AFL++ shmem bitmap")?;
        let id: ShMemId = shm.id();
        env::set_var(AFL_SHM_ENV_VAR, id.to_string());
        Ok(Self { shm })
    }

    /// Raw mutable pointer into the shared-memory region.
    /// The caller must ensure this pointer is not outlived by the bitmap.
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        // ShMem: DerefMut<Target = [u8]>; slice.as_mut_ptr() gives *mut u8.
        (*self.shm).as_mut_ptr()
    }

    /// Length of the bitmap in bytes.
    pub fn len(&self) -> usize {
        (*self.shm).len()
    }

    /// The shmem ID string — pass to `__AFL_SHM_ID` in each child process so
    /// v1 and v2 write into their own independent coverage bitmaps.
    pub fn id_str(&self) -> String {
        self.shm.id().to_string()
    }
}

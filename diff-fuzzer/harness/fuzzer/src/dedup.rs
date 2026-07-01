//! Divergence deduplication.
//!
//! Before saving a diverging input we compute a hash (using the strategy from
//! `[dedup]` in runtime_config.toml) and attempt to create a file named
//! `<hash>.lock` in the crash subdir using O_EXCL.  Only the first process to
//! create the lock file saves the input — subsequent processes with identical
//! hashes skip.  This matches the C wrappers' dedup logic exactly.

use crate::config::DedupConfig;
use std::fs::{self, OpenOptions};
use std::io::Write as IoWrite;
use std::path::Path;

pub struct DivergenceDeduplicator<'a> {
    cfg: &'a DedupConfig,
}

impl<'a> DivergenceDeduplicator<'a> {
    pub fn new(cfg: &'a DedupConfig) -> Self {
        Self { cfg }
    }

    /// Try to save `input_bytes` to `subdir/<hash>.<ext>`.
    ///
    /// Returns `Some(hash)` if the input was saved (first time this hash was
    /// seen), `None` if it was a duplicate. The hash lets the caller name a
    /// sidecar file (e.g. `<hash>.cov.json`) next to the saved input.
    pub fn try_save(
        &self,
        tag: &str,
        input_bytes: &[u8],
        crashes_dir: &Path,
        subdir: &str,
        file_extension: &str,
    ) -> std::io::Result<Option<u64>> {
        let hash = self.cfg.hash(tag, input_bytes);
        let dir = crashes_dir.join(subdir);
        fs::create_dir_all(&dir)?;

        let lock_path = dir.join(format!("{:016x}.lock", hash));
        // O_EXCL: only the first caller wins.
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                // Lock file created — this is a unique divergence.
                // Write input bytes to the actual corpus file.
                let input_path = dir.join(format!("{:016x}.{}", hash, file_extension));
                fs::write(&input_path, input_bytes)?;
                // Write a minimal note into the lock file (human debugging aid).
                let _ = write!(f, "hash={:016x} tag={}\n", hash, tag);
                Ok(Some(hash))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Already seen — duplicate.
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ByteRegion, DedupStrategy};

    fn full_content_cfg() -> DedupConfig {
        DedupConfig {
            strategy: DedupStrategy::FullContent,
            regions: vec![],
        }
    }

    fn region_cfg(regions: Vec<(usize, usize)>) -> DedupConfig {
        DedupConfig {
            strategy: DedupStrategy::Regions,
            regions: regions.into_iter().map(|(s, l)| ByteRegion { start: s, len: l }).collect(),
        }
    }

    #[test]
    fn first_save_succeeds() {
        let dir = std::env::temp_dir().join("dedup_test_first_save");
        let _ = fs::remove_dir_all(&dir);

        let cfg = full_content_cfg();
        let dedup = DivergenceDeduplicator::new(&cfg);
        let result = dedup.try_save("rule1", b"input_a", &dir, "rule1", "rb").unwrap();
        assert!(result.is_some(), "first save should return the hash");

        // Verify the input file was actually written.
        let entries: Vec<_> = fs::read_dir(dir.join("rule1"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().map(|x| x == "rb").unwrap_or(false))
            .collect();
        assert_eq!(entries.len(), 1, "should have written exactly one input file");
        assert_eq!(fs::read(entries[0].path()).unwrap(), b"input_a");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_is_rejected() {
        let dir = std::env::temp_dir().join("dedup_test_duplicate");
        let _ = fs::remove_dir_all(&dir);

        let cfg = full_content_cfg();
        let dedup = DivergenceDeduplicator::new(&cfg);
        let first  = dedup.try_save("rule1", b"same", &dir, "rule1", "rb").unwrap();
        let second = dedup.try_save("rule1", b"same", &dir, "rule1", "rb").unwrap();
        assert!(first.is_some(), "first save should succeed");
        assert!(second.is_none(), "identical input should be rejected as duplicate");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn different_inputs_save_separately() {
        let dir = std::env::temp_dir().join("dedup_test_diff_inputs");
        let _ = fs::remove_dir_all(&dir);

        let cfg = full_content_cfg();
        let dedup = DivergenceDeduplicator::new(&cfg);
        let a = dedup.try_save("rule1", b"input_a", &dir, "rule1", "rb").unwrap();
        let b = dedup.try_save("rule1", b"input_b", &dir, "rule1", "rb").unwrap();
        assert!(a.is_some());
        assert!(b.is_some(), "different content should not collide");

        // Two .rb files should exist.
        let count = fs::read_dir(dir.join("rule1"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().map(|x| x == "rb").unwrap_or(false))
            .count();
        assert_eq!(count, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn different_tags_save_separately() {
        let dir = std::env::temp_dir().join("dedup_test_diff_tags");
        let _ = fs::remove_dir_all(&dir);

        let cfg = full_content_cfg();
        let dedup = DivergenceDeduplicator::new(&cfg);
        // Same input bytes, different rule IDs → different subdirectories
        // and different hashes (because the tag is folded into the hash).
        let a = dedup.try_save("cond3", b"same_input", &dir, "cond3", "rb").unwrap();
        let b = dedup.try_save("cond4", b"same_input", &dir, "cond4", "rb").unwrap();
        assert!(a.is_some());
        assert!(b.is_some(), "same input under different tags should both save");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regions_strategy_deduplicates_by_region() {
        let dir = std::env::temp_dir().join("dedup_test_regions");
        let _ = fs::remove_dir_all(&dir);

        // Only hash bytes [0..4).  Inputs that differ only after byte 4
        // should be considered duplicates.
        let cfg = region_cfg(vec![(0, 4)]);
        let dedup = DivergenceDeduplicator::new(&cfg);

        let a = dedup.try_save("rule", b"ABCDxxxx", &dir, "rule", "rb").unwrap();
        let b = dedup.try_save("rule", b"ABCDyyyy", &dir, "rule", "rb").unwrap();
        assert!(a.is_some(), "first save should succeed");
        assert!(b.is_none(), "inputs matching in the hashed region should be duplicates");

        // Different bytes in the region → not a duplicate.
        let c = dedup.try_save("rule", b"EFGHxxxx", &dir, "rule", "rb").unwrap();
        assert!(c.is_some(), "different region bytes should save separately");

        let _ = fs::remove_dir_all(&dir);
    }
}

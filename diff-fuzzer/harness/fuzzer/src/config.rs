//! TOML configuration schema for the differential fuzzer.
//!
//! Each CVE instance has a `runtime_config.toml` that fully parameterises the
//! fuzzer binary.  No code changes are needed when adding a new CVE — only a
//! new config file.

use anyhow::{bail, Result};
use dfw_common::divergence::DivergenceRule;
use serde::Deserialize;
use std::path::{Path, PathBuf};

// ── Top-level config ──────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct CveConfig {
    pub target:     TargetConfig,
    pub output:     OutputConfig,
    pub gate:       GateConfig,
    pub dedup:      DedupConfig,
    pub divergence: DivergenceConfig,
    pub corpus:     CorpusConfig,
    pub fuzzer:     FuzzerConfig,
}

impl CveConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let cfg: CveConfig = toml::from_str(&text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if self.gate.marker_count == 0 {
            bail!("[gate] marker_count must be > 0");
        }
        if self.divergence.rules.is_empty() {
            bail!("[divergence] rules must not be empty");
        }
        Ok(())
    }

    // NOTE: stderr-content divergence was retired; `needs_stderr_capture` is
    // gone. The `v1_stderr`/`v2_stderr` predicate targets no longer exist.
    // Stdout capture below is unaffected.

    /// True if `output.compare_stdout` is set, or if any divergence rule
    /// predicate targets v1/v2 stdout.
    pub fn needs_stdout_capture(&self) -> bool {
        use dfw_common::divergence::PredicateTarget;
        if self.output.compare_stdout {
            return true;
        }
        self.divergence.rules.iter().any(|r| {
            r.predicates.iter().any(|p| {
                matches!(
                    p.target,
                    PredicateTarget::V1Stdout | PredicateTarget::V2Stdout
                )
            })
        })
    }
}

// ── [target] ─────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct TargetConfig {
    /// Path to the v1 (unpatched) binary inside the container.
    pub v1_bin: String,
    /// Path to the v2 (patched) binary inside the container.
    pub v2_bin: String,
    /// Argument templates for v1.  `{input}` is replaced with the temp input
    /// file path; `{pid}` with the fuzzer's PID.
    pub v1_args: Vec<String>,
    /// Argument templates for v2.
    pub v2_args: Vec<String>,
    /// Optional pre-run step: same binary, different args, run before v1_args.
    /// Use when the vulnerability requires a two-step invocation
    #[serde(default)]
    pub v1_setup_args: Option<Vec<String>>,
    /// Optional pre-run step args for v2 (same semantics as v1_setup_args).
    #[serde(default)]
    pub v2_setup_args: Option<Vec<String>>,
    /// Optional working directory for v1 child process (GPAC: per-PID dir).
    /// Template placeholders `{pid}` are expanded at runtime.
    pub v1_workdir: Option<String>,
    /// Optional working directory for v2 child process.
    pub v2_workdir: Option<String>,
    /// ASAN_OPTIONS string set in the child's environment.
    #[serde(default = "default_asan_options")]
    pub asan_options: String,
    /// Maximum bytes captured from child stderr (default: 256 KB).
    /// Retained for config back-compat (legacy TOMLs set it); no longer read
    /// since stderr-content divergence was retired and stderr is never captured.
    #[serde(default = "default_stderr_buf")]
    #[allow(dead_code)]
    pub stderr_buf_bytes: usize,
    /// Maximum bytes captured from child stdout (default: 256 KB).
    /// Only used when `compare_stdout = true` in [output].
    #[serde(default = "default_stdout_buf")]
    pub stdout_buf_bytes: usize,
    /// Per-run timeout in milliseconds.  Child is SIGKILL'd if it exceeds this.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Use AFL++ forkserver mode (default true).  Set false to use the
    /// fork+exec `DiffProcessExecutor` — required for setup_args configs whose
    /// two-step invocation doesn't fit the forkserver protocol.
    #[serde(default = "default_forkserver")]
    pub forkserver: bool,
}

fn default_asan_options() -> String {
    "detect_leaks=1:halt_on_error=1".to_owned()
}

fn default_stderr_buf() -> usize {
    256 * 1024
}

fn default_stdout_buf() -> usize {
    256 * 1024
}

fn default_timeout_ms() -> u64 {
    5000
}

fn default_forkserver() -> bool {
    true
}

/// Expand `{input}`, `{pid}`, and `{output}` placeholders in an args template.
///
/// - `{input}`  → temp input file path
/// - `{pid}`    → fuzzer process PID (for per-PID uniqueness)
/// - `{output}` → per-run output file/dir path (used when the binary writes
///                its output to a path passed as an argument, e.g. ImageMagick)
pub fn expand_args(
    templates: &[String],
    input_path: &str,
    pid: u32,
    output_path: &str,
) -> Vec<String> {
    templates
        .iter()
        .map(|t| {
            t.replace("{input}", input_path)
                .replace("{pid}", &pid.to_string())
                .replace("{output}", output_path)
        })
        .collect()
}

/// Expand `{pid}` in a workdir template and return a `PathBuf`.
pub fn expand_workdir(template: &str, pid: u32) -> PathBuf {
    PathBuf::from(template.replace("{pid}", &pid.to_string()))
}

// ── [output] ─────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct OutputConfig {
    /// How to compare v1 and v2 outputs after both processes exit.
    pub comparison: OutputComparison,
    /// File extension for the per-run output files (e.g. `"ppm"`).
    /// Only used when `comparison = "file"`.
    #[serde(default)]
    pub file_extension: String,
    /// Optional external diff command.  Receives two file paths as arguments.
    /// Exit 0 = same, 1 = different, 2+ = error (falls back to built-in comparer).
    #[serde(default)]
    pub diff_command: Option<String>,
    /// Whether to capture and compare stdout from v1 and v2.  When true,
    /// stdout divergence is OR'd into the existing `OutputDiffers` condition.
    /// Default: false (stdout is redirected to /dev/null).
    #[serde(default)]
    pub compare_stdout: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputComparison {
    /// No output files (mruby, PATTERN without output).
    None,
    /// Compare two single output files byte-for-byte.
    File,
    /// Compare two output directories (sorted filename list + content).
    Dir,
}

// ── [gate] ───────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct GateConfig {
    /// How to combine the reserved marker bytes into a "patch reached" signal.
    pub mode: GateMode,
    /// Number of reserved marker bytes at the tail of the AFL++ shmem bitmap.
    /// Each byte corresponds to one patch-derived instrumentation site that the
    /// builder reserved at compile time.
    pub marker_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateMode {
    /// Pass if ANY reserved marker byte was set during the run.
    Any,
    /// Pass if ALL reserved marker bytes were set during the run.
    All,
    // Prefix removed in Phase 1.5; legacy stderr-scan path is gone.
}

impl GateConfig {
    /// Number of bitmap marker bytes for this gate. Each entry corresponds to
    /// one reserved tail byte in the AFL++ shmem.
    pub fn n_markers(&self) -> usize {
        self.marker_count
    }
}

/// Combine N marker bytes into a single "patch reached" bool per the gate mode.
///
/// - `Any`: true iff at least one byte is nonzero.
/// - `All`: true iff every byte is nonzero AND there is at least one byte.
pub fn combine_marker_bytes(mode: GateMode, bytes: &[u8]) -> bool {
    match mode {
        GateMode::Any => bytes.iter().any(|&b| b != 0),
        GateMode::All => !bytes.is_empty() && bytes.iter().all(|&b| b != 0),
    }
}

// ── [dedup] ──────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct DedupConfig {
    pub strategy: DedupStrategy,
    /// Only used when `strategy = "regions"`.
    #[serde(default)]
    pub regions: Vec<ByteRegion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DedupStrategy {
    FullContent,
    Regions,
}

/// A byte region in the input file used for deduplication hashing.
#[derive(Debug, Clone, Deserialize)]
pub struct ByteRegion {
    /// Byte offset from start of file.
    pub start: usize,
    /// Number of bytes.
    pub len: usize,
}

impl DedupConfig {
    pub fn hash(&self, tag: &str, content: &[u8]) -> u64 {
        match self.strategy {
            DedupStrategy::FullContent => {
                dfw_common::hash::full_content_hash(tag, content)
            }
            DedupStrategy::Regions => {
                let regions: Vec<(usize, usize)> =
                    self.regions.iter().map(|r| (r.start, r.len)).collect();
                dfw_common::hash::region_hash(tag, content, &regions)
            }
        }
    }
}

// ── [divergence] ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct DivergenceConfig {
    /// Rules evaluated in order; first match wins.
    pub rules: Vec<DivergenceRule>,
}

// ── [corpus] ─────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct CorpusConfig {
    /// Directory of seed inputs.
    pub seeds_dir: PathBuf,
    /// Root output directory.  Diverging inputs are saved under
    /// `output_dir/crashes/<subdir>/`.
    pub output_dir: PathBuf,
    /// File extension for saved diverging inputs (e.g. `"rla"`, `"rb"`).
    pub file_extension: String,
}

// ── [fuzzer] ─────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct FuzzerConfig {
    /// AFL++ coverage bitmap size.  Must match what the instrumented binaries
    /// were compiled with (AFL++ default: 65536).
    #[serde(default = "default_map_size")]
    pub map_size: usize,
    /// Optional: run for at most this many seconds, then exit.
    pub max_seconds: Option<u64>,
}

fn default_map_size() -> usize {
    65536
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── expand_args / expand_workdir ─────────────────────────────────────────

    #[test]
    fn expand_args_replaces_all_placeholders() {
        let templates = vec![
            "-i".to_string(),
            "{input}".to_string(),
            "-o".to_string(),
            "{output}".to_string(),
            "--pid={pid}".to_string(),
        ];
        let result = expand_args(&templates, "/tmp/in.mp4", 42, "/tmp/out.mp4");
        assert_eq!(result, vec!["-i", "/tmp/in.mp4", "-o", "/tmp/out.mp4", "--pid=42"]);
    }

    #[test]
    fn expand_args_no_placeholders_unchanged() {
        let templates = vec!["--verbose".to_string(), "--strict".to_string()];
        let result = expand_args(&templates, "/tmp/in", 1, "/tmp/out");
        assert_eq!(result, vec!["--verbose", "--strict"]);
    }

    #[test]
    fn expand_args_multiple_placeholders_in_one_arg() {
        let templates = vec!["{input}:{output}:{pid}".to_string()];
        let result = expand_args(&templates, "a", 9, "b");
        assert_eq!(result, vec!["a:b:9"]);
    }

    #[test]
    fn expand_workdir_replaces_pid() {
        let result = expand_workdir("/tmp/work_{pid}", 123);
        assert_eq!(result, PathBuf::from("/tmp/work_123"));
    }

    #[test]
    fn expand_workdir_no_placeholder() {
        let result = expand_workdir("/tmp/fixed", 999);
        assert_eq!(result, PathBuf::from("/tmp/fixed"));
    }

    // ── GateConfig helper ───────────────────────────────────────────────────

    fn gate(mode: GateMode, marker_count: usize) -> GateConfig {
        GateConfig { mode, marker_count }
    }

    // ── CveConfig::load + validation ────────────────────────────────────────

    fn write_toml(dir: &Path, name: &str, content: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, content).unwrap();
        p
    }

    /// Minimal valid TOML that satisfies all required fields and validation.
    const MINIMAL_VALID_TOML: &str = r#"
[target]
v1_bin = "/bin/v1"
v2_bin = "/bin/v2"
v1_args = ["{input}"]
v2_args = ["{input}"]

[output]
comparison = "none"

[gate]
mode = "any"
marker_count = 1

[dedup]
strategy = "full_content"

[[divergence.rules]]
id = "cond3"
condition = "exit_codes_differ"

[corpus]
seeds_dir = "/tmp/seeds"
output_dir = "/tmp/out"
file_extension = "bin"

[fuzzer]
max_seconds = 60
"#;

    #[test]
    fn load_minimal_valid_config() {
        let dir = std::env::temp_dir().join("cfg_test_valid");
        std::fs::create_dir_all(&dir).unwrap();
        let path = write_toml(&dir, "valid.toml", MINIMAL_VALID_TOML);

        let cfg = CveConfig::load(&path).expect("should parse valid config");
        assert_eq!(cfg.target.v1_bin, "/bin/v1");
        assert_eq!(cfg.fuzzer.map_size, 65536); // default
        assert_eq!(cfg.target.timeout_ms, 5000); // default
        assert!(cfg.output.diff_command.is_none());
        // New stdout fields default correctly.
        assert!(!cfg.output.compare_stdout);
        assert_eq!(cfg.target.stdout_buf_bytes, 256 * 1024);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_compare_stdout_parses_when_set() {
        let toml = MINIMAL_VALID_TOML.replace(
            "[output]\ncomparison = \"none\"",
            "[output]\ncomparison = \"none\"\ncompare_stdout = true",
        );
        let dir = std::env::temp_dir().join("cfg_test_compare_stdout");
        std::fs::create_dir_all(&dir).unwrap();
        let path = write_toml(&dir, "stdout.toml", &toml);

        let cfg = CveConfig::load(&path).expect("should parse config with compare_stdout");
        assert!(cfg.output.compare_stdout);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_stdout_buf_bytes_custom_value() {
        let toml = MINIMAL_VALID_TOML.replace(
            "v2_args = [\"{input}\"]",
            "v2_args = [\"{input}\"]\nstdout_buf_bytes = 1024",
        );
        let dir = std::env::temp_dir().join("cfg_test_stdout_buf");
        std::fs::create_dir_all(&dir).unwrap();
        let path = write_toml(&dir, "buf.toml", &toml);

        let cfg = CveConfig::load(&path).expect("should parse config with stdout_buf_bytes");
        assert_eq!(cfg.target.stdout_buf_bytes, 1024);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_zero_marker_count() {
        let toml = MINIMAL_VALID_TOML.replace(
            "marker_count = 1",
            "marker_count = 0",
        );
        let dir = std::env::temp_dir().join("cfg_test_zero_marker_count");
        std::fs::create_dir_all(&dir).unwrap();
        let path = write_toml(&dir, "bad.toml", &toml);

        let err = CveConfig::load(&path).unwrap_err();
        assert!(
            err.to_string().contains("marker_count must be > 0"),
            "expected marker_count validation error, got: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_empty_rules() {
        let toml = MINIMAL_VALID_TOML.replace(
            "[[divergence.rules]]\nid = \"cond3\"\ncondition = \"exit_codes_differ\"",
            "[divergence]\nrules = []",
        );
        let dir = std::env::temp_dir().join("cfg_test_empty_rules");
        std::fs::create_dir_all(&dir).unwrap();
        let path = write_toml(&dir, "bad.toml", &toml);

        let err = CveConfig::load(&path).unwrap_err();
        assert!(
            err.to_string().contains("rules must not be empty"),
            "expected rules validation error, got: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── needs_stdout_capture ─────────────────────────────────────────────────

    fn cfg_with_rules(rules_toml: &str) -> CveConfig {
        let toml = MINIMAL_VALID_TOML.replace(
            "[[divergence.rules]]\nid = \"cond3\"\ncondition = \"exit_codes_differ\"",
            rules_toml,
        );
        let tid = format!("{:?}", std::thread::current().id());
        let dir = std::env::temp_dir().join(format!(
            "cfg_test_helper_{}_{}",
            std::process::id(),
            tid.replace(['(', ')', ' '], "_"),
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = write_toml(&dir, "h.toml", &toml);
        let cfg = CveConfig::load(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        cfg
    }

    #[test]
    fn needs_stdout_capture_false_for_minimal_config() {
        let cfg = cfg_with_rules(
            "[[divergence.rules]]\nid = \"r\"\ncondition = \"exit_codes_differ\"",
        );
        assert!(!cfg.needs_stdout_capture());
    }

    #[test]
    fn needs_stdout_capture_true_when_compare_stdout_set() {
        let toml = MINIMAL_VALID_TOML.replace(
            "[output]\ncomparison = \"none\"",
            "[output]\ncomparison = \"none\"\ncompare_stdout = true",
        );
        let dir = std::env::temp_dir().join(format!("cfg_test_cs_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = write_toml(&dir, "cs.toml", &toml);
        let cfg = CveConfig::load(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(cfg.needs_stdout_capture());
    }

    #[test]
    fn needs_stdout_capture_true_for_v1_stdout_predicate() {
        let cfg = cfg_with_rules(
            "[[divergence.rules]]\nid = \"r\"\ncondition = \"exit_codes_differ\"\n\
             [[divergence.rules.predicates]]\ntarget = \"v1_stdout\"\ncontains = \"X\"",
        );
        assert!(cfg.needs_stdout_capture());
    }

    // ── n_markers / combine_marker_bytes ────────────────────────────────────────

    #[test]
    fn n_markers_returns_marker_count() {
        let g = gate(GateMode::Any, 3);
        assert_eq!(g.n_markers(), 3);
        let g = gate(GateMode::All, 1);
        assert_eq!(g.n_markers(), 1);
    }

    #[test]
    fn combine_any_true_when_any_byte_nonzero() {
        assert!(combine_marker_bytes(GateMode::Any, &[0, 0, 1]));
        assert!(combine_marker_bytes(GateMode::Any, &[1, 0, 0]));
        assert!(combine_marker_bytes(GateMode::Any, &[0, 1, 0]));
    }

    #[test]
    fn combine_any_false_when_all_bytes_zero() {
        assert!(!combine_marker_bytes(GateMode::Any, &[0, 0, 0]));
    }

    #[test]
    fn combine_any_false_for_empty_slice() {
        assert!(!combine_marker_bytes(GateMode::Any, &[]));
    }

    #[test]
    fn combine_all_true_only_when_every_byte_nonzero() {
        assert!(combine_marker_bytes(GateMode::All, &[1, 1, 1]));
        assert!(combine_marker_bytes(GateMode::All, &[1, 2, 3]));
        assert!(!combine_marker_bytes(GateMode::All, &[1, 0, 1]));
        assert!(!combine_marker_bytes(GateMode::All, &[0, 0, 0]));
    }

    #[test]
    fn combine_all_false_for_empty_slice() {
        // Vacuously true mathematically, but for our use case "no markers fired"
        // should never imply "patch reached".
        assert!(!combine_marker_bytes(GateMode::All, &[]));
    }

    // ── target.forkserver ────────────────────────────────────────────────────

    #[test]
    fn forkserver_defaults_true() {
        let dir = std::env::temp_dir().join("cfg_test_forkserver_default");
        std::fs::create_dir_all(&dir).unwrap();
        let path = write_toml(&dir, "fs.toml", MINIMAL_VALID_TOML);
        let cfg = CveConfig::load(&path).unwrap();
        assert!(cfg.target.forkserver, "forkserver should default to true");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forkserver_false_parses() {
        let toml = MINIMAL_VALID_TOML.replace(
            "v2_args = [\"{input}\"]",
            "v2_args = [\"{input}\"]\nforkserver = false",
        );
        let dir = std::env::temp_dir().join("cfg_test_forkserver_false");
        std::fs::create_dir_all(&dir).unwrap();
        let path = write_toml(&dir, "fs.toml", &toml);
        let cfg = CveConfig::load(&path).unwrap();
        assert!(!cfg.target.forkserver);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

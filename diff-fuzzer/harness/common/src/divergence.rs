use serde::{Deserialize, Serialize};

/// The outcome of running one version of the target binary.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessResult {
    /// True if the process was killed by a signal (WIFSIGNALED).
    pub is_signaled: bool,
    /// Exit code when !is_signaled (WEXITSTATUS).  None if signaled.
    pub exit_code: Option<i32>,
    /// Signal number when is_signaled (WTERMSIG).  None if exited normally.
    pub signal_num: Option<i32>,
    /// Child stderr is no longer captured; this field is retained but always empty.
    pub stderr: Vec<u8>,
    /// Captured stdout bytes (up to stdout_buf_bytes from config).
    /// Only populated when `compare_stdout = true` in the output config.
    #[serde(default)]
    pub stdout: Vec<u8>,
}

impl ProcessResult {
    /// True if this result indicates an ASAN-detected error.  ASAN with
    /// halt_on_error=1 calls _exit(1), so WIFEXITED=true, WEXITSTATUS=1,
    /// and the stderr contains the ASAN summary line.
    pub fn has_asan_report(&self) -> bool {
        self.stderr_contains("SUMMARY: AddressSanitizer:")
    }

    /// Convenience: search the captured stderr for a substring.
    pub fn stderr_contains(&self, needle: &str) -> bool {
        // stderr is raw bytes; treat as lossy UTF-8 for substring search
        let s = String::from_utf8_lossy(&self.stderr);
        s.contains(needle)
    }

    /// Convenience: search the captured stdout for a substring.
    pub fn stdout_contains(&self, needle: &str) -> bool {
        let s = String::from_utf8_lossy(&self.stdout);
        s.contains(needle)
    }
}

/// The four primary divergence conditions, matching the C wrappers'
/// cond1..cond4 logic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionKind {
    /// Condition 1: v1 exited normally, v2 was killed by a signal (regression).
    V2SignalKilled,
    /// Condition 2: both v1 and v2 were killed by signals.
    BothSignalKilled,
    /// Condition 3: neither signaled; exit codes differ.
    ExitCodesDiffer,
    /// Condition 4: both exited 0; output files/dirs differ.
    OutputDiffers,
    /// Condition 5: v1 was killed by a signal, v2 was not (vulnerability in v1).
    V1SignalKilled,
}

/// Which process output buffer a predicate inspects.
///
/// NOTE: stderr-content divergence was RETIRED and is unsupported. The former
/// `V1Stderr`/`V2Stderr` targets (and the `v1_stderr`/`v2_stderr` TOML predicate
/// values) no longer exist; configs that still reference them are non-loadable
/// reference artifacts. Stdout comparison stays. (`ProcessResult.stderr` itself
/// is retained for the setup-failure diagnostic in the executor — unrelated.)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PredicateTarget {
    V1Stdout,
    V2Stdout,
}

/// A single predicate on a stdout buffer.  `contains` and `not_contains` are
/// both optional; both must pass if specified (AND semantics within one
/// Predicate; all Predicates in a rule also use AND semantics).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Predicate {
    pub target: PredicateTarget,
    pub contains: Option<String>,
    pub not_contains: Option<String>,
}

impl Predicate {
    pub fn matches(&self, r1: &ProcessResult, r2: &ProcessResult) -> bool {
        let buf = match self.target {
            PredicateTarget::V1Stdout => &r1.stdout,
            PredicateTarget::V2Stdout => &r2.stdout,
        };
        let text = String::from_utf8_lossy(buf);
        if let Some(ref needle) = self.contains {
            if !text.contains(needle.as_str()) {
                return false;
            }
        }
        if let Some(ref needle) = self.not_contains {
            if text.contains(needle.as_str()) {
                return false;
            }
        }
        true
    }
}

/// A single divergence classification rule.  Rules are evaluated in TOML
/// order; the first matching rule wins.  An empty `predicates` list matches
/// any input that satisfies `condition` (catch-all).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DivergenceRule {
    /// Subdirectory name under `findings/crashes/` where matching inputs
    /// are saved (e.g., `"cond3_exit_code"`).
    pub id: String,
    /// Which of the four primary conditions must hold.
    pub condition: ConditionKind,
    /// Additional constraints on stdout content.  All must pass (AND).
    #[serde(default)]
    pub predicates: Vec<Predicate>,
}

impl DivergenceRule {
    /// Returns true if this rule matches the given pair of results.
    /// `cond_kind` must already match `self.condition`; this function
    /// only checks the predicates.
    pub fn predicates_match(&self, r1: &ProcessResult, r2: &ProcessResult) -> bool {
        self.predicates.iter().all(|p| p.matches(r1, r2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── ProcessResult helpers ────────────────────────────────────────────────

    fn result_with_stderr(stderr: &str) -> ProcessResult {
        ProcessResult {
            stderr: stderr.as_bytes().to_vec(),
            ..Default::default()
        }
    }

    fn result_with_stdout(stdout: &str) -> ProcessResult {
        ProcessResult {
            stdout: stdout.as_bytes().to_vec(),
            ..Default::default()
        }
    }

    // ── ProcessResult tests ─────────────────────────────────────────────────

    #[test]
    fn stderr_contains_finds_substring() {
        let r = result_with_stderr("some output PATCH_REACHED more output");
        assert!(r.stderr_contains("PATCH_REACHED"));
    }

    #[test]
    fn stderr_contains_rejects_missing_substring() {
        let r = result_with_stderr("clean exit");
        assert!(!r.stderr_contains("PATCH_REACHED"));
    }

    #[test]
    fn stderr_contains_handles_empty_stderr() {
        let r = ProcessResult::default();
        assert!(!r.stderr_contains("anything"));
    }

    #[test]
    fn has_asan_report_detects_asan_summary() {
        let r = result_with_stderr(
            "==12345==ERROR: AddressSanitizer: heap-buffer-overflow\n\
             SUMMARY: AddressSanitizer: heap-buffer-overflow in foo\n"
        );
        assert!(r.has_asan_report());
    }

    #[test]
    fn has_asan_report_rejects_clean_stderr() {
        let r = result_with_stderr("normal program output\n");
        assert!(!r.has_asan_report());
    }

    #[test]
    fn has_asan_report_rejects_partial_match() {
        // Contains "AddressSanitizer" but not the full SUMMARY line.
        let r = result_with_stderr("AddressSanitizer is enabled\n");
        assert!(!r.has_asan_report());
    }

    // ── stdout_contains tests ───────────────────────────────────────────────

    #[test]
    fn stdout_contains_finds_substring() {
        let r = result_with_stdout("hello world");
        assert!(r.stdout_contains("hello"));
    }

    #[test]
    fn stdout_contains_rejects_missing_substring() {
        let r = result_with_stdout("hello world");
        assert!(!r.stdout_contains("goodbye"));
    }

    #[test]
    fn stdout_contains_empty_when_not_captured() {
        // Default ProcessResult has empty stdout (compare_stdout was false).
        let r = ProcessResult::default();
        assert!(!r.stdout_contains("anything"));
    }

    // ── Predicate tests ─────────────────────────────────────────────────────
    // NOTE: stderr-content divergence was retired; predicates can only target
    // v1/v2 stdout now. The former V1Stderr/V2Stderr predicate tests were
    // removed; the contains/not_contains semantics are exercised via stdout.

    #[test]
    fn predicate_contains_v1_stdout() {
        let r1 = result_with_stdout("interpreter output: null-deref");
        let r2 = result_with_stdout("clean");
        let p = Predicate {
            target: PredicateTarget::V1Stdout,
            contains: Some("null-deref".into()),
            not_contains: None,
        };
        assert!(p.matches(&r1, &r2));
    }

    #[test]
    fn predicate_contains_checks_correct_target() {
        // "null-deref" is in v1 stdout, but predicate targets v2.
        let r1 = result_with_stdout("interpreter output: null-deref");
        let r2 = result_with_stdout("clean");
        let p = Predicate {
            target: PredicateTarget::V2Stdout,
            contains: Some("null-deref".into()),
            not_contains: None,
        };
        assert!(!p.matches(&r1, &r2));
    }

    #[test]
    fn predicate_not_contains_rejects_when_present() {
        let r1 = result_with_stdout("detected memory leaks");
        let r2 = result_with_stdout("");
        let p = Predicate {
            target: PredicateTarget::V1Stdout,
            contains: None,
            not_contains: Some("memory leaks".into()),
        };
        assert!(!p.matches(&r1, &r2));
    }

    #[test]
    fn predicate_not_contains_passes_when_absent() {
        let r1 = result_with_stdout("null pointer dereference");
        let r2 = result_with_stdout("");
        let p = Predicate {
            target: PredicateTarget::V1Stdout,
            contains: None,
            not_contains: Some("memory leaks".into()),
        };
        assert!(p.matches(&r1, &r2));
    }

    #[test]
    fn predicate_both_contains_and_not_contains() {
        // Must contain "value" AND must not contain "leak".
        let r1 = result_with_stdout("computed value: 42");
        let r2 = result_with_stdout("");
        let p = Predicate {
            target: PredicateTarget::V1Stdout,
            contains: Some("value".into()),
            not_contains: Some("leak".into()),
        };
        assert!(p.matches(&r1, &r2));

        // Same predicate, but stdout also mentions "leak" → fails.
        let r1_leak = result_with_stdout("computed value: detected memory leak");
        assert!(!p.matches(&r1_leak, &r2));
    }

    #[test]
    fn predicate_no_constraints_always_matches() {
        let r1 = result_with_stdout("anything");
        let r2 = result_with_stdout("whatever");
        let p = Predicate {
            target: PredicateTarget::V1Stdout,
            contains: None,
            not_contains: None,
        };
        assert!(p.matches(&r1, &r2));
    }

    #[test]
    fn predicate_targets_v1_stdout() {
        let r1 = ProcessResult {
            stdout: b"interpreter output: 42".to_vec(),
            ..Default::default()
        };
        let r2 = ProcessResult::default();
        let p = Predicate {
            target: PredicateTarget::V1Stdout,
            contains: Some("42".into()),
            not_contains: None,
        };
        assert!(p.matches(&r1, &r2));
    }

    #[test]
    fn predicate_targets_v2_stdout() {
        let r1 = ProcessResult::default();
        let r2 = ProcessResult {
            stdout: b"error: undefined method".to_vec(),
            ..Default::default()
        };
        let p = Predicate {
            target: PredicateTarget::V2Stdout,
            contains: Some("undefined method".into()),
            not_contains: None,
        };
        assert!(p.matches(&r1, &r2));
    }

    #[test]
    fn predicate_v1_stdout_does_not_match_v1_stderr() {
        // "output" is in v1's stderr, not stdout — V1Stdout predicate should fail.
        let r1 = ProcessResult {
            stderr: b"output in stderr".to_vec(),
            ..Default::default()
        };
        let r2 = ProcessResult::default();
        let p = Predicate {
            target: PredicateTarget::V1Stdout,
            contains: Some("output".into()),
            not_contains: None,
        };
        assert!(!p.matches(&r1, &r2));
    }

    // ── DivergenceRule tests ────────────────────────────────────────────────

    #[test]
    fn rule_empty_predicates_always_matches() {
        let rule = DivergenceRule {
            id: "cond3".into(),
            condition: ConditionKind::ExitCodesDiffer,
            predicates: vec![],
        };
        let r1 = result_with_stderr("anything");
        let r2 = result_with_stderr("whatever");
        assert!(rule.predicates_match(&r1, &r2));
    }

    #[test]
    fn rule_all_predicates_must_pass() {
        // Two predicates: v2 stdout must contain "ERR" AND v1 stdout
        // must not contain "leak".
        let rule = DivergenceRule {
            id: "cond1_stdout".into(),
            condition: ConditionKind::V2SignalKilled,
            predicates: vec![
                Predicate {
                    target: PredicateTarget::V2Stdout,
                    contains: Some("ERR".into()),
                    not_contains: None,
                },
                Predicate {
                    target: PredicateTarget::V1Stdout,
                    contains: None,
                    not_contains: Some("leak".into()),
                },
            ],
        };

        // Both pass.
        let r1 = result_with_stdout("clean exit");
        let r2 = result_with_stdout("ERR: error detected");
        assert!(rule.predicates_match(&r1, &r2));

        // First passes, second fails (v1 has "leak").
        let r1_leak = result_with_stdout("detected memory leak");
        assert!(!rule.predicates_match(&r1_leak, &r2));

        // First fails (v2 has no "ERR").
        let r2_clean = result_with_stdout("normal exit");
        assert!(!rule.predicates_match(&r1, &r2_clean));
    }
}

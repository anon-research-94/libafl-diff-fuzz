"""Per-project verdict extractors for the regression interpreter.

Tier 2 of the interpreter: turn one suite's raw log/artifacts into a normalized
set of named failing tests. Missing/failed extraction degrades to Tier-1
(count- then exit-code-level) comparison via `extract()`.
"""
from __future__ import annotations
from dataclasses import dataclass, field
import json
import re
from pathlib import Path


@dataclass
class NormalizedResult:
    failures: set[str] | None              # named failing tests, or None if not extractable
    counts: dict = field(default_factory=dict)   # {"passed":int|None,"failed":int|None,"total":int|None}
    source: str = "extractor"              # "extractor" | "exitcode"


# ── gpac ──────────────────────────────────────────────────────────────────────
# all_results.xml: <test name=".." result=".."/>. A gpac "test" is a script of several
# sub-steps; result concatenates each sub-step verdict ("dash:Fail import:Fail"), so the
# test fails if any sub-step is Fail/Error.
_GPAC_TEST = re.compile(r'name="([^"]+)"[^>]*result="([^"]*)"')
_GPAC_HDR = re.compile(r'TestsPassed="(\d+)"\s+TestsFailed="(\d+)"')
_GPAC_NUMTESTS = re.compile(r'NumTests="(\d+)"')
# Repeat-flaky WHOLE tests (network/streaming/timing families found by a 20x repeat-run
# probe); their nondeterministic verdicts otherwise create false vuln-vs-patched diffs.
_GPAC_FLAKY = re.compile(
    r'^(http|https|dash-read|rtp|rtsp|sock|route|llhls|jsf-xhr'
    r'|gpac-uncache|gpac-alias|avmix-port|mp4box-dashrip|mp4box-wget)'
    r'|bt-.*http|gpac-filter-.*-\d+th$')
# Repeat-flaky SUB-STEPS inside otherwise-real tests (mp4box-misc/udpwrite,
# dash-clone/hls-clone): proven to flip OK<->Fail on a FIXED build (incl. on vuln) by a
# repeat-run experiment. Dropped from the failing sub-steps; the parent test still
# fails if any NON-flaky sub-step fails.
_GPAC_FLAKY_SUBSTEP = re.compile(r'^(udpwrite|hls-clone|hls1)$')


def _gpac_real_failure(name: str, result: str) -> bool:
    """A test is a genuine failure if a non-flaky sub-step reports Fail/Error; flaky
    whole-tests and flaky sub-steps are excluded."""
    if not re.search(r"fail|error", result, re.I):
        return False                              # passed / no failing sub-step
    if _GPAC_FLAKY.search(name):
        return False                              # whole test is a known flaky family
    # sub-step verdicts are space-separated "<sub>:<verdict>"; the verdict may carry
    # spaces ("Fail(ret code 139)"), so key off the first token of each.
    failing = [tok.split(":", 1)[0] for tok in result.split()
               if ":" in tok and re.search(r"fail|error", tok.split(":", 1)[1], re.I)]
    if not failing:
        return True                               # fail/error present but unparseable -> keep
    return any(not _GPAC_FLAKY_SUBSTEP.match(sub) for sub in failing)


def extract_gpac(run_dir: Path) -> NormalizedResult | None:
    # New layout copies only the XML (artifacts/all_results.xml); older sweeps copied
    # the whole results dir (artifacts/results/all_results.xml). Read whichever exists.
    adir = run_dir / "artifacts"
    xml = next((p for p in (adir / "all_results.xml", adir / "results" / "all_results.xml")
                if p.is_file()), None)
    if xml is None:
        return None
    text = xml.read_text(errors="replace")
    failures = {name for name, result in _GPAC_TEST.findall(text)
                if _gpac_real_failure(name, result)}
    m = _GPAC_HDR.search(text)
    passed = int(m.group(1)) if m else None
    failed = int(m.group(2)) if m else None
    # total = NumTests (stable suite size), NOT passed+failed: the pass/fail/unknown
    # split drifts run-to-run on gpac's flaky suite and false-flags the same-suite
    # check. Fall back to passed+failed only if NumTests is absent.
    nt = _GPAC_NUMTESTS.search(text)
    total = (int(nt.group(1)) if nt
             else (passed + failed) if (passed is not None and failed is not None) else None)
    return NormalizedResult(failures, {"passed": passed, "failed": failed, "total": total},
                            "extractor")


# ── njs ───────────────────────────────────────────────────────────────────────
# njs prints "<test path> FAILED" per failing file; summary lines contain "[".
_NJS_FAIL = re.compile(r"^(?P<name>\S.*?) FAILED$")


def _read_test_logs(run_dir: Path) -> str:
    return "\n".join(p.read_text(errors="replace")
                     for p in sorted(run_dir.glob("test_*.log")))


def extract_njs(run_dir: Path) -> NormalizedResult | None:
    text = _read_test_logs(run_dir)
    if not text:
        return None
    failures = set()
    for line in text.splitlines():
        if "[" in line:                     # skip "... FAILED [x/y]" summaries
            continue
        m = _NJS_FAIL.match(line.strip())
        if m:
            failures.add(m.group("name"))
    return NormalizedResult(failures, {"failed": len(failures)}, "extractor")


# ── automake TAP (imagemagick, libarchive, jq, liblouis, libplist, libredwg) ──
# per-test "PASS:/FAIL: <name>" lines + a "# PASS:/# FAIL:/# TOTAL: N" summary.
_AM_LINE = re.compile(r"^(PASS|FAIL|XFAIL|XPASS|SKIP|ERROR):\s+(.+)$")
_AM_COUNT = re.compile(r"^#\s+(PASS|FAIL|TOTAL):\s+(\d+)", re.M)


def extract_automake(run_dir: Path) -> NormalizedResult | None:
    text = _read_test_logs(run_dir)
    if not text:
        return None
    failures = set()
    saw_line = False
    for line in text.splitlines():
        m = _AM_LINE.match(line.strip())
        if m:
            saw_line = True
            if m.group(1) in ("FAIL", "XPASS", "ERROR"):
                # drop trailing "(exit status: N)" automake appends to FAIL lines
                failures.add(re.sub(r"\s*\(exit status:.*\)$", "", m.group(2)).strip())
    counts = {k.lower(): int(v) for k, v in _AM_COUNT.findall(text)}
    return NormalizedResult(failures if saw_line else None,
                            {"passed": counts.get("pass"), "failed": counts.get("fail"),
                             "total": counts.get("total")},
                            "extractor")


extract_imagemagick = extract_automake   # back-compat alias


# ── ctest (libjpeg-turbo, libdwarf, libheif) ────────────────────────────────────
# per-test "Test #N: <name> .... Passed|***Failed" + "M tests failed out of T" summary.
_CTEST_LINE = re.compile(r"Test\s+#\d+:\s+(\S+)\s")
_CTEST_TOTAL = re.compile(r"tests passed,\s*(\d+)\s+tests failed out of\s+(\d+)")


def extract_ctest(run_dir: Path) -> NormalizedResult | None:
    text = _read_test_logs(run_dir)
    if not text:
        return None
    failures, passed, saw = set(), 0, False
    for line in text.splitlines():
        m = _CTEST_LINE.search(line)
        if not m:
            continue
        saw = True
        if "Passed" in line:
            passed += 1
        else:                          # ***Failed / ***Not Run / ***Timeout
            failures.add(m.group(1))
    mt = _CTEST_TOTAL.search(text)
    total = int(mt.group(2)) if mt else None
    failed = int(mt.group(1)) if mt else len(failures)
    return NormalizedResult(failures if saw else None,
                            {"passed": passed or None, "failed": failed, "total": total},
                            "extractor")


# ── matio (autotest) ────────────────────────────────────────────────────────────
# autotest prints "<n>: <desc>  ok|FAILED|skipped (<file>:<line>)" + run/skip summary.
_MATIO_LINE = re.compile(r"^\s*(\d+):\s+.*?\s+(ok|FAILED|skipped)\b")
_MATIO_RUN = re.compile(r"(\d+)\s+tests were run")


def extract_matio(run_dir: Path) -> NormalizedResult | None:
    text = _read_test_logs(run_dir)
    if not text:
        return None
    failures, saw = set(), False
    for line in text.splitlines():
        m = _MATIO_LINE.match(line)
        if not m:
            continue
        saw = True
        if m.group(2) == "FAILED":
            failures.add(m.group(1))          # autotest test number
    mr = _MATIO_RUN.search(text)
    return NormalizedResult(failures if saw else None,
                            {"failed": len(failures), "total": int(mr.group(1)) if mr else None},
                            "extractor")


# ── wabt (test/run-tests.py) ────────────────────────────────────────────────────
# run-tests.py prints "+ test/<path> (Ns)" for pass, "- test/<path>" for fail.
_WABT_PASS = re.compile(r"^\+\s+(test/\S+)", re.M)
_WABT_FAIL = re.compile(r"^-\s+(test/\S+)", re.M)


def extract_wabt(run_dir: Path) -> NormalizedResult | None:
    text = _read_test_logs(run_dir)
    if not text:
        return None
    passed = set(_WABT_PASS.findall(text))
    failures = set(_WABT_FAIL.findall(text))
    if not passed and not failures:
        return None
    return NormalizedResult(failures,
                            {"passed": len(passed), "failed": len(failures),
                             "total": len(passed) + len(failures)},
                            "extractor")


# ── mruby ─────────────────────────────────────────────────────────────────────
# mrbtest/bintest print "Total/OK/KO" summaries plus, per failing test, a top-level
# "Fail: <desc> (mrbgems: <gem>)" line (nested "    Fail: assert_*" detail is indented,
# so anchor at column 0). Named failures -> high-confidence set diff; KO is assertion-
# level (one failing test can have several), so counts and the named set differ by design.
_MRUBY_TOTAL = re.compile(r"^\s*Total:\s*(\d+)", re.M)
_MRUBY_KO = re.compile(r"^\s*KO:\s*(\d+)", re.M)
_MRUBY_FAIL = re.compile(r"^Fail:\s+(.+?)\s*$", re.M)


def extract_mruby(run_dir: Path) -> NormalizedResult | None:
    text = _read_test_logs(run_dir)
    if not text:
        return None
    totals = [int(x) for x in _MRUBY_TOTAL.findall(text)]
    kos = [int(x) for x in _MRUBY_KO.findall(text)]
    if not totals:
        return None
    failures = set(_MRUBY_FAIL.findall(text))
    return NormalizedResult(failures,
                            {"total": sum(totals), "failed": sum(kos)},
                            "extractor")


# ── exiv2 (test/Makefile bash runner) ───────────────────────────────────────────
# `make test` prints "Running <script> ..." per test and "result = N" only when that
# script failed (rc != 0). Failure = the script whose Running line precedes a result.
_EXIV2_RUN = re.compile(r"^Running\s+(\S+)")
_EXIV2_RESULT = re.compile(r"^result\s*=\s*\d+")


def extract_exiv2(run_dir: Path) -> NormalizedResult | None:
    text = _read_test_logs(run_dir)
    if not text:
        return None
    failures, cur, total = set(), None, 0
    for line in text.splitlines():
        line = line.strip()
        m = _EXIV2_RUN.match(line)
        if m:
            cur, total = m.group(1), total + 1
        elif cur and _EXIV2_RESULT.match(line):
            failures.add(cur)
    if total == 0:
        return None
    return NormalizedResult(failures, {"failed": len(failures), "total": total}, "extractor")


# ── libsndfile (custom test harness, NOT automake TAP) ──────────────────────────
# Each test prints "    <name>  : [detail ...] ok" on pass, "... n/a" on skip; a failing
# test errors and exit(1)s, aborting `make check` (no clean fail token). So: pass = test
# line ending in "ok"; skip = "n/a"; anything else on a test line = failure (best-effort —
# an abort also drops the tests after it). Section headers sit at column 0, so the
# 2-space indent anchor skips them.
_SNDFILE_TEST = re.compile(r"^\s{2,}(\S.*?)\s*:\s*\S.*$")
_SNDFILE_OK = re.compile(r"\bok\s*$")
_SNDFILE_SKIP = re.compile(r"\bn/a\s*$")


def extract_libsndfile(run_dir: Path) -> NormalizedResult | None:
    text = _read_test_logs(run_dir)
    if not text:
        return None
    passed, failures, saw = 0, set(), False
    for line in text.splitlines():
        m = _SNDFILE_TEST.match(line)
        if not m:
            continue
        saw = True
        if _SNDFILE_OK.search(line):
            passed += 1
        elif _SNDFILE_SKIP.search(line):
            continue                       # n/a -> skipped, not a failure
        else:
            failures.add(m.group(1).strip())
    if not saw:
        return None
    return NormalizedResult(failures, {"passed": passed, "failed": len(failures),
                                       "total": passed + len(failures)}, "extractor")


# ── dispatch + Tier-1 fallback ────────────────────────────────────────────────

EXTRACTORS = {
    "gpac": extract_gpac,
    "njs": extract_njs,
    "mruby": extract_mruby,
    # automake TAP (make check)
    "imagemagick": extract_automake,
    "libarchive": extract_automake,
    "jq": extract_automake,
    "liblouis": extract_automake,
    "libplist": extract_automake,
    "libredwg": extract_automake,   # make -C test/unit-testing check is automake TAP
    # libsndfile: custom harness ("<name> : ... ok"), NOT automake TAP
    "libsndfile": extract_libsndfile,
    # exiv2 bash test runner
    "exiv2": extract_exiv2,
    # ctest
    "libjpeg-turbo": extract_ctest,
    "libdwarf": extract_ctest,
    "libheif": extract_ctest,
    # custom runners
    "matio": extract_matio,
    "wabt": extract_wabt,
}


def _exitcode_fallback(run_dir: Path) -> NormalizedResult:
    """Tier 1: count failing test steps from result.json exit codes."""
    failed = 0
    rj = run_dir / "result.json"
    if rj.is_file():
        try:
            steps = json.loads(rj.read_text()).get("steps", [])
            failed = sum(1 for s in steps
                         if s.get("phase") == "test" and s.get("exit_code", 0) != 0)
        except (ValueError, OSError):
            pass
    return NormalizedResult(None, {"failed": failed}, "exitcode")


def extract(project: str, run_dir: Path) -> NormalizedResult:
    fn = EXTRACTORS.get(project)
    if fn is not None:
        try:
            nr = fn(Path(run_dir))
            if nr is not None:
                return nr
        except Exception:  # noqa: BLE001 — never let a parser break the run; fall back
            pass
    return _exitcode_fallback(Path(run_dir))

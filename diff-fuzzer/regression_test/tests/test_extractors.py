import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import extractors as ex

FIX = Path(__file__).resolve().parent / "fixtures"


def test_gpac_extractor_names_failures(tmp_path):
    run = tmp_path; (run / "artifacts" / "results").mkdir(parents=True)
    (run / "artifacts" / "results" / "all_results.xml").write_text(
        (FIX / "gpac_all_results.xml").read_text())
    nr = ex.extract_gpac(run)
    assert nr.failures == {"aac-ps", "bifs-all-isom"}
    assert nr.counts["failed"] == 2 and nr.counts["passed"] == 2
    assert nr.source == "extractor"


def test_gpac_extractor_reads_narrowed_artifact_path(tmp_path):
    # new layout copies only the XML to artifacts/all_results.xml (not the whole dir)
    run = tmp_path; (run / "artifacts").mkdir(parents=True)
    (run / "artifacts" / "all_results.xml").write_text(
        (FIX / "gpac_all_results.xml").read_text())
    nr = ex.extract_gpac(run)
    assert nr.failures == {"aac-ps", "bifs-all-isom"}
    assert nr.source == "extractor"


def test_gpac_extractor_total_uses_numtests(tmp_path):
    # NumTests is the stable suite size; passed+failed drifts run-to-run with the
    # flaky "unknown" bucket, so `total` (the same-suite key) must come from NumTests.
    run = tmp_path; (run / "artifacts" / "results").mkdir(parents=True)
    (run / "artifacts" / "results" / "all_results.xml").write_text(
        '<?xml version="1.0"?>\n<GPACTestSuite>\n'
        '<TestSuiteResults NumTests="10" NumSubtests="20" TestsPassed="2" '
        'TestsFailed="2" TestsLeaked="0" TestsUnknown="6" />\n'
        ' <test name="a" result="dash:Fail "></test>\n</GPACTestSuite>\n')
    nr = ex.extract_gpac(run)
    assert nr.counts["total"] == 10          # NumTests, not passed+failed (=4)
    assert nr.counts["passed"] == 2 and nr.counts["failed"] == 2


def test_gpac_extractor_filters_flaky_families(tmp_path):
    # repeat-flaky network/streaming tests are dropped from failures; stable ones kept.
    run = tmp_path; (run / "artifacts" / "results").mkdir(parents=True)
    (run / "artifacts" / "results" / "all_results.xml").write_text(
        '<?xml version="1.0"?>\n<GPACTestSuite>\n'
        '<TestSuiteResults NumTests="5" TestsPassed="0" TestsFailed="5" />\n'
        ' <test name="http-server" result="dash:Fail "></test>\n'
        ' <test name="rtsp-server-dynurl" result="Fail "></test>\n'
        ' <test name="gpac-filter-1source-2sink-shared-4th" result="Fail "></test>\n'
        ' <test name="mp4box-misc" result="Fail "></test>\n'
        ' <test name="counter_cues_cts-edits" result="Fail "></test>\n'
        '</GPACTestSuite>\n')
    nr = ex.extract_gpac(run)
    assert nr.failures == {"mp4box-misc", "counter_cues_cts-edits"}


def test_gpac_extractor_filters_probe_confirmed_flaky(tmp_path):
    # A 15x repeat probe (identical code) found these 6 tests vary verdict run-to-run.
    # They must all be dropped from failures so they can't forge vuln-vs-patched diffs.
    # Guards the filter against silently narrowing below the proven-flaky set.
    run = tmp_path; (run / "artifacts").mkdir(parents=True)
    names = ["dash-read-abort", "dash-read-seek", "dash-read-auto",
             "gpac-uncache", "gpac-alias", "http-mp4-seek"]
    body = "".join(f'<test name="{n}" result="Fail "></test>\n' for n in names)
    (run / "artifacts" / "all_results.xml").write_text(
        '<?xml version="1.0"?>\n<GPACTestSuite>\n'
        '<TestSuiteResults NumTests="6" TestsPassed="0" TestsFailed="6" />\n'
        f'{body}</GPACTestSuite>\n')
    assert ex.extract_gpac(run).failures == set()


def test_gpac_extractor_drops_flaky_substep_only(tmp_path):
    # A real test (mp4box-misc) that fails ONLY on a known-flaky sub-step (udpwrite, a
    # UDP-write timing test) is not a failure — the flaky sub-step is excluded and the
    # test's other sub-steps passed. Proven flaky by a repeat-run experiment (OK x8, Fail x1).
    run = tmp_path; (run / "artifacts").mkdir(parents=True)
    (run / "artifacts" / "all_results.xml").write_text(
        '<?xml version="1.0"?>\n<GPACTestSuite>\n'
        '<TestSuiteResults NumTests="1" TestsPassed="0" TestsFailed="1" />\n'
        ' <test name="mp4box-misc" result="udpwrite:Fail "></test>\n'
        '</GPACTestSuite>\n')
    assert ex.extract_gpac(run).failures == set()


def test_gpac_extractor_keeps_real_failure_alongside_flaky_substep(tmp_path):
    # If the same test ALSO fails a non-flaky sub-step, it stays a real failure — a flaky
    # sub-step must never mask a genuine regression elsewhere in the same script.
    run = tmp_path; (run / "artifacts").mkdir(parents=True)
    (run / "artifacts" / "all_results.xml").write_text(
        '<?xml version="1.0"?>\n<GPACTestSuite>\n'
        '<TestSuiteResults NumTests="1" TestsPassed="0" TestsFailed="1" />\n'
        ' <test name="mp4box-misc" result="udpwrite:Fail mux:Fail "></test>\n'
        '</GPACTestSuite>\n')
    assert ex.extract_gpac(run).failures == {"mp4box-misc"}


def test_gpac_extractor_drops_hls_clone_substep_with_spaces(tmp_path):
    # dash-clone failing on hls-clone (intermittent SIGSEGV) is dropped; the verdict
    # carries spaces "(ret code 139)" which must not break sub-step parsing.
    run = tmp_path; (run / "artifacts").mkdir(parents=True)
    (run / "artifacts" / "all_results.xml").write_text(
        '<?xml version="1.0"?>\n<GPACTestSuite>\n'
        '<TestSuiteResults NumTests="1" TestsPassed="0" TestsFailed="1" />\n'
        ' <test name="dash-clone" result="hls1:HashSourceNotFound hls-clone:Fail(ret code 139) "></test>\n'
        '</GPACTestSuite>\n')
    assert ex.extract_gpac(run).failures == set()


def test_gpac_extractor_keeps_dash_clone_real_substep(tmp_path):
    # dash-clone failing on a non-flaky sub-step stays a real failure.
    run = tmp_path; (run / "artifacts").mkdir(parents=True)
    (run / "artifacts" / "all_results.xml").write_text(
        '<?xml version="1.0"?>\n<GPACTestSuite>\n'
        '<TestSuiteResults NumTests="1" TestsPassed="0" TestsFailed="1" />\n'
        ' <test name="dash-clone" result="seg:Fail "></test>\n'
        '</GPACTestSuite>\n')
    assert ex.extract_gpac(run).failures == {"dash-clone"}


def test_njs_extractor_names_failed_files(tmp_path):
    (tmp_path / "test_00.log").write_text((FIX / "njs_test.log").read_text())
    nr = ex.extract_njs(tmp_path)
    assert nr.failures == {"test/fs/methods.t.js", "test/fs/promises_05.t.js"}
    assert nr.source == "extractor"


def test_imagemagick_extractor_parses_automake(tmp_path):
    (tmp_path / "test_00.log").write_text((FIX / "imagemagick_test.log").read_text())
    nr = ex.extract_imagemagick(tmp_path)
    assert nr.failures == {"tests/validate-formats-disk"}
    assert nr.counts["failed"] == 1 and nr.counts["passed"] == 2


def test_mruby_extractor_counts(tmp_path):
    (tmp_path / "test_01.log").write_text((FIX / "mruby_test.log").read_text())
    nr = ex.extract_mruby(tmp_path)
    assert nr.failures == set()             # all-pass log -> named set is empty (high conf)
    assert nr.counts["failed"] == 0         # summed KO
    assert nr.counts["total"] == 1515       # 1454 + 61


def test_mruby_extractor_names_failures(tmp_path):
    # top-level "Fail: <desc>" lines are the failing tests; indented "    Fail: assert_*"
    # detail must NOT be counted. KO (assertion-level) differs from the named-test count.
    (tmp_path / "test_01.log").write_text((FIX / "mruby_fail_test.log").read_text())
    nr = ex.extract_mruby(tmp_path)
    assert nr.failures == {
        "regression for #1564 (mrbgems: mruby-bin-mruby)",
        "mruby -c option (mrbgems: mruby-bin-mruby)",
        "unhandled exception (mrbgems: mruby-bin-mruby)",
        "codegen error (mrbgems: mruby-bin-mruby)",
        "top level local variables are in file scope (mrbgems: mruby-bin-mruby)",
    }
    assert nr.counts["failed"] == 12        # KO is assertion-level (5 tests, 12 assertions)
    assert nr.counts["total"] == 1515


def test_extract_dispatches_and_falls_back(tmp_path):
    # unknown project with a failing test step -> exit-code fallback
    (tmp_path / "result.json").write_text(json.dumps({
        "steps": [{"phase": "test", "index": 0, "exit_code": 2}]}))
    nr = ex.extract("unknown_project", tmp_path)
    assert nr.source == "exitcode"
    assert nr.failures is None and nr.counts["failed"] == 1


def test_extract_uses_registered_extractor(tmp_path):
    (tmp_path / "test_00.log").write_text("test/x.t.js FAILED\n")
    nr = ex.extract("njs", tmp_path)
    assert nr.source == "extractor" and nr.failures == {"test/x.t.js"}


def test_automake_strips_exit_status_and_reads_total(tmp_path):
    (tmp_path / "test_00.log").write_text(
        "PASS: tests/jq.test\n"
        "FAIL: tests/shtest (exit status: 1)\n"
        "# TOTAL: 8\n# PASS: 7\n# FAIL: 1\n")
    nr = ex.extract_automake(tmp_path)
    assert nr.failures == {"tests/shtest"}              # "(exit status: 1)" stripped
    assert nr.counts["total"] == 8 and nr.counts["failed"] == 1


def test_ctest_extractor_names_failures(tmp_path):
    (tmp_path / "test_00.log").write_text(
        "1/4 Test #1: encode ...........................***Failed    0.05 sec\n"
        "2/4 Test #2: region ..........................***Failed    0.07 sec\n"
        "3/4 Test #3: uncompressed_decode ..............   Passed    0.08 sec\n"
        "4/4 Test #4: uncompressed_encode ..............   Passed    0.63 sec\n"
        "50% tests passed, 2 tests failed out of 4\n")
    nr = ex.extract_ctest(tmp_path)
    assert nr.failures == {"encode", "region"}
    assert nr.counts["passed"] == 2 and nr.counts["failed"] == 2 and nr.counts["total"] == 4


def test_matio_extractor_names_failed_numbers(tmp_path):
    (tmp_path / "test_00.log").write_text(
        "  1: Read struct field names                          ok\n"
        "972: Read slab of uint64 array from struct as uint8   FAILED (mat5_readslab.at:2301)\n"
        "973: Read slab of int32 array as double               skipped (mat5.at:10)\n"
        "ERROR: 2262 tests were run,\n")
    nr = ex.extract_matio(tmp_path)
    assert nr.failures == {"972"}
    assert nr.counts["failed"] == 1 and nr.counts["total"] == 2262


def test_wabt_extractor_names_failing_tests(tmp_path):
    (tmp_path / "test_00.log").write_text(
        "+ test/wasm2c/spec/const.txt (100.378s)\n"
        "- test/binary/bad-alignment.txt\n"
        "+ test/dump/names.txt (0.1s)\n"
        "- test/strip/basic.txt\n")
    nr = ex.extract_wabt(tmp_path)
    assert nr.failures == {"test/binary/bad-alignment.txt", "test/strip/basic.txt"}
    assert nr.counts["passed"] == 2 and nr.counts["failed"] == 2 and nr.counts["total"] == 4


def test_extract_dispatches_new_project_keys(tmp_path):
    # the new projects are registered and route to their extractor
    (tmp_path / "test_00.log").write_text("- test/x.txt\n+ test/y.txt (1s)\n")
    assert ex.extract("wabt", tmp_path).failures == {"test/x.txt"}
    (tmp_path / "test_00.log").write_text("FAIL: tests/foo\n# FAIL: 1\n")
    assert ex.extract("libarchive", tmp_path).failures == {"tests/foo"}


def test_exiv2_extractor_names_failed_scripts(tmp_path):
    # "result = N" follows the Running line of the script that failed
    (tmp_path / "test_00.log").write_text(
        "Running addmoddel.sh ...\n"
        "Running bugfixes-test.sh ...\n"
        "result = 1\n"
        "Running conversions.sh ...\n"
        "Running tiff-test.sh ...\n"
        "result = 2\n")
    nr = ex.extract_exiv2(tmp_path)
    assert nr.failures == {"bugfixes-test.sh", "tiff-test.sh"}
    assert nr.counts["total"] == 4 and nr.counts["failed"] == 2


def test_extract_libredwg_uses_automake(tmp_path):
    # libredwg unit-testing check is automake TAP -> routed to extract_automake
    (tmp_path / "test_00.log").write_text("PASS: arc\nFAIL: bits_test\n# TOTAL: 50\n# FAIL: 1\n")
    nr = ex.extract("libredwg", tmp_path)
    assert nr.source == "extractor" and nr.failures == {"bits_test"} and nr.counts["total"] == 50


def test_libsndfile_extractor_parses_custom_harness(tmp_path):
    # libsndfile's harness (real captured format): "<name> : ... ok" pass, "n/a" skip,
    # a test line without "ok" = fail. Headers and make[] lines (column 0) are ignored.
    (tmp_path / "test_00.log").write_text(
        "Making check in src\n"
        "    File offsets are 64 bit                  : ok\n"
        "    test_endswap_short                       : ok\n"
        "    Pedantic header test           : n/a\n"
        "    error_value_test               : error.aiff .............. ok\n"
        "Testing WAV metadata manipulation:\n"
        "    Empty fail test                :ok\n"
        "    broken_thing_test              : something went wrong\n"
        "make[1]: Nothing to be done for 'check'.\n")
    nr = ex.extract_libsndfile(tmp_path)
    assert nr.failures == {"broken_thing_test"}        # only the no-"ok" test line
    assert nr.counts["passed"] == 4 and nr.counts["failed"] == 1   # n/a skipped, headers ignored
    assert nr.source == "extractor"


def test_extract_libsndfile_routes_off_automake(tmp_path):
    # libsndfile now routes to extract_libsndfile; an all-"ok" run -> empty failure set
    # (extract_automake would have returned None here -> valid=0 in the probe).
    (tmp_path / "test_00.log").write_text("    Copy test    : ok\n")
    nr = ex.extract("libsndfile", tmp_path)
    assert nr.source == "extractor" and nr.failures == set() and nr.counts["passed"] == 1

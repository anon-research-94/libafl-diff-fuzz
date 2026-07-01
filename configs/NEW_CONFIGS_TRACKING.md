# New-Configs Tracking Board

_Bootstrapped by new_configs_prep.py (do NOT regenerate — it drops completed CVEs).
Hand-maintained from here: flip `todo` → `smoke-PASS` as each variant is created, smoke-tested, and committed._

**Status legend:** `todo` = to create · `smoke-PASS` = created + smoke-tested PASS (7/7 checks) + committed ·
`created` = created + validate_configs + create_variant marker/gate check; container-smoke deferred per
the Tier B/C spec (only the `vuln_vs_dev` foundation is fully smoked, derived variants are not) ·
`smoke-FAIL` = created but smoke failed (needs triage) · `present` = pre-existing (before this campaign) ·
`blocked(0-marker)` = non-instrumentable, MM-deferred batch (31 variants) ·
`deferred(instr)` = v1 crash suppressed by the instrumentation (compile-time); see Deferred notes below ·
`deferred(fdn-blocked)` = canonical foundation unbuildable (0-marker dev+secbench fix, e.g. preprocessor typo); model variants parked (libarchive-2019-11463) ·
`deferred(no-input)` = no fuzzable input file — network client/server target (libiec61850, libmodbus).

**Progress:** 42 CVEs · 337 to create · **48 smoke-PASS · 158 created** · 92 remaining · 31 blocked · 14 deferred(instr) · 8 deferred(fdn-blocked) · 7 deferred(no-input) · 10 deferred(msan, validated).  `*`=imagemagick-2018-5248 foundation valid but check 6 objectives=0 (empty 0-byte seed; accepted).

### Deferred — instrumentation suppresses v1 crash (`deferred(instr)`)
Root cause (both): the build_harness instrumentation (marker line + injected `__dfw_bitmap`
constructor block) is a COMPILE-TIME codegen interaction that makes ASAN miss the crash, so v1
doesn't crash under the fuzzer (verified by controlled builds — neither marker nor injection
alone suppresses; only the combination does; not map_size). Real fix = change the injection so
it doesn't perturb codegen (shared tooling, separate effort). v1-must-crash check catches this class.
- **exiv2-2018-17230** (7 variants): heap-buffer-overflow (iccProfile under-alloc, tiffimage.cpp).
  Plain build crashes (exit 134); build_harness v1 exits 0. Verified facts: repro `exiv2 {input}`
  (TIFF), map_size 55790 edges → 65536, output via stdout (compare_stdout), poc_seed.tiff retained.
  Validating models: secbench, agentic-5.2, smola-5.2.
- **njs-2022-29779** (7 variants): uninitialized `deleted->start[i]` in njs_array_prototype_splice;
  same instrumentation-suppression cause (earlier "uninit flakiness" framing was incomplete). ALSO
  has a marker-on-wrong-branch issue (auto-placed in the `if(ret==NJS_OK)` THEN; fix is the new ELSE)
  → branch-precise MM marker needed too. Verified facts: repro `njs {input}` (.js), map_size 20411
  edges → 65536, stdout (compare_stdout), poc_seed.js retained. Validating models: secbench, agentic-5.2, smola-5-mini.

### Driver-harness CVE — liblouis-2023-26768 (the ONLY one in this set)
Unlike every other CVE (each driven by a **CLI tool** — MP4Box, bsdtar, magick, heif-convert, …),
this CVE has **no CLI tool** that reaches the bug. SEC-bench instead ships a **libFuzzer harness**:
`/testcase/driver-API-*.c` defines `LLVMFuzzerTestOneInput(data,size)` (here it passes the input
bytes as a filename to `lou_logFile`) and has **no `main()`**. secb's own `repro` builds that harness
into one (vulnerable) binary and runs it on the poc file. To fit the diff-fuzzer (run a binary on an
input file, v1 vs v2, with AFL coverage + the `__dfw_bitmap` gate marker), the build_config does:
1. Build the project as a **static lib** (`--disable-shared`, ASAN, `/src/aflplusplus/afl-clang-fast`).
2. Compile the harness `.c` + a **tiny standalone `main`** (reads `argv[1]` file → `LLVMFuzzerTestOneInput`)
   linked against the static lib → the v1/v2 driver binaries. That main is a ~15-line file we wrote
   (equivalent to LLVM's `StandaloneFuzzTargetMain.c`), **base64-embedded** in the build_config so no
   shared tooling changes. The gate marker lives in the patched library file (compiled into the lib).
**Do NOT link AFL++'s `libAFLDriver.a`.** Its driver `main` runs AFL-integration logic (deferred
forkserver via `__afl_manual_init` + a persistent **shmem-testcase** loop) keyed on `__AFL_SHM_ID`
(which the executor sets for coverage), so it waits for inputs delivered through AFL's shared-memory
testcase buffer and **hangs** — the diff-fuzzer instead delivers each input by **overwriting a file**
and forking. The plain custom `main` has none of that; it relies only on the **standard forkserver
injected by afl-clang-fast** (same as every CLI-tool target), so the normal `DiffForkserverExecutor`
drives it: `forkserver=true` (default), stdout-capture/FS_OPT_STDOUT intact (compiler unchanged).
`map_size=65536`: static linking pulls in only the harnessed code (~65 coverage edges), but the gate
marker sits at `map_size-1`, so the floor is 65536. Surveyed all of Tier C — every other remaining
CVE is a CLI tool (or a no-input network server: libiec61850, libmodbus); **liblouis-2023-26768 is
the only driver-harness CVE**, so this recipe is effectively a one-off.

| tier | cve | variant | status | patches |
|---|---|---|---|---|
| B | exiv2.cve-2018-17230 | vuln_vs_dev | deferred(instr) | dev_patch.diff |
| B | exiv2.cve-2018-17230 | vuln_vs_secbench | deferred(instr) | model_patch.diff |
| B | exiv2.cve-2018-17230 | dev_vs_secbench | deferred(instr) | dev_patch.diff|model_patch.diff |
| B | exiv2.cve-2018-17230 | vuln_vs_agentic-5.2 | deferred(instr) | agenticrepair_gpt-5.2.diff |
| B | exiv2.cve-2018-17230 | dev_vs_agentic-5.2 | deferred(instr) | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | exiv2.cve-2018-17230 | vuln_vs_smola-5.2 | deferred(instr) | smola_gpt-5.2.diff |
| B | exiv2.cve-2018-17230 | dev_vs_smola-5.2 | deferred(instr) | dev_patch.diff|smola_gpt-5.2.diff |
| A | faad2.cve-2018-20357 | vuln_vs_dev | present | dev_patch.diff |
| A | faad2.cve-2018-20357 | vuln_vs_secbench | present | model_patch.diff |
| A | faad2.cve-2018-20357 | dev_vs_secbench | present | dev_patch.diff|model_patch.diff |
| A | faad2.cve-2018-20357 | vuln_vs_agentic-5-mini | present | agenticrepair_gpt-5-mini.diff |
| A | faad2.cve-2018-20357 | dev_vs_agentic-5-mini | present | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| A | faad2.cve-2018-20357 | vuln_vs_agentic-5.2 | present | agenticrepair_gpt-5.2.diff |
| A | faad2.cve-2018-20357 | dev_vs_agentic-5.2 | present | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| A | faad2.cve-2018-20357 | vuln_vs_smola-5-mini | blocked(0-marker) | smola_gpt-5-mini.diff |
| A | faad2.cve-2018-20357 | dev_vs_smola-5-mini | present | dev_patch.diff|smola_gpt-5-mini.diff |
| A | faad2.cve-2018-20357 | vuln_vs_smola-5.2 | present | smola_gpt-5.2.diff |
| A | faad2.cve-2018-20357 | dev_vs_smola-5.2 | present | dev_patch.diff|smola_gpt-5.2.diff |
| B | gpac.cve-2022-2454 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| B | gpac.cve-2022-2454 | vuln_vs_secbench | created | model_patch.diff |
| B | gpac.cve-2022-2454 | dev_vs_secbench | created (hand-built) | dev_patch.diff|model_patch.diff |
| B | gpac.cve-2022-2454 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| B | gpac.cve-2022-2454 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| B | gpac.cve-2022-2454 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| B | gpac.cve-2022-2454 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | gpac.cve-2022-2454 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| B | gpac.cve-2022-2454 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| B | gpac.cve-2022-2454 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| B | gpac.cve-2022-2454 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| B | gpac.cve-2023-42298 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| B | gpac.cve-2023-42298 | vuln_vs_secbench | created | model_patch.diff |
| B | gpac.cve-2023-42298 | dev_vs_secbench | created (hand-built) | dev_patch.diff|model_patch.diff |
| B | gpac.cve-2023-42298 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| B | gpac.cve-2023-42298 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| B | gpac.cve-2023-42298 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| B | gpac.cve-2023-42298 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | gpac.cve-2023-42298 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| B | gpac.cve-2023-42298 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| B | gpac.cve-2023-42298 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| B | gpac.cve-2023-42298 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| B | imagemagick.cve-2018-5248 | vuln_vs_dev | smoke-PASS* (hand-built) | dev_patch.diff |
| B | imagemagick.cve-2018-5248 | vuln_vs_secbench | created | model_patch.diff |
| B | imagemagick.cve-2018-5248 | dev_vs_secbench | created (hand-built) | dev_patch.diff|model_patch.diff |
| B | imagemagick.cve-2018-5248 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| B | imagemagick.cve-2018-5248 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| B | imagemagick.cve-2018-5248 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| B | imagemagick.cve-2018-5248 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | imagemagick.cve-2018-5248 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| B | imagemagick.cve-2018-5248 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| B | imagemagick.cve-2018-6405 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| B | imagemagick.cve-2018-6405 | vuln_vs_secbench | created | model_patch.diff |
| B | imagemagick.cve-2018-6405 | dev_vs_secbench | created (hand-built) | dev_patch.diff|model_patch.diff |
| B | imagemagick.cve-2018-6405 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| B | imagemagick.cve-2018-6405 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| B | imagemagick.cve-2018-6405 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| B | imagemagick.cve-2018-6405 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | imagemagick.cve-2018-6405 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| B | imagemagick.cve-2018-6405 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| B | imagemagick.cve-2018-6405 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| B | imagemagick.cve-2018-6405 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| A | imagemagick.cve-2022-1115 | vuln_vs_dev | present | dev_patch.diff |
| A | imagemagick.cve-2022-1115 | vuln_vs_secbench | smoke-PASS | model_patch.diff |
| A | imagemagick.cve-2022-1115 | dev_vs_secbench | smoke-PASS (hand-built) | dev_patch.diff|model_patch.diff |
| A | imagemagick.cve-2022-1115 | vuln_vs_agentic-5-mini | smoke-PASS | agenticrepair_gpt-5-mini.diff |
| A | imagemagick.cve-2022-1115 | dev_vs_agentic-5-mini | smoke-PASS | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| A | imagemagick.cve-2022-1115 | vuln_vs_agentic-5.2 | smoke-PASS | agenticrepair_gpt-5.2.diff |
| A | imagemagick.cve-2022-1115 | dev_vs_agentic-5.2 | smoke-PASS | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| A | imagemagick.cve-2022-1115 | vuln_vs_smola-5.2 | present | smola_gpt-5.2.diff |
| A | imagemagick.cve-2022-1115 | dev_vs_smola-5.2 | smoke-PASS | dev_patch.diff|smola_gpt-5.2.diff |
| C | libarchive.cve-2017-14503 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| C | libarchive.cve-2017-14503 | vuln_vs_secbench | created | model_patch.diff |
| C | libarchive.cve-2017-14503 | dev_vs_secbench | smoke-PASS (hand-built) | dev_patch.diff|model_patch.diff |
| C | libarchive.cve-2017-14503 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| C | libarchive.cve-2017-14503 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | libarchive.cve-2017-14503 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| C | libarchive.cve-2017-14503 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| C | libarchive.cve-2017-14503 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| C | libarchive.cve-2017-14503 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| C | libarchive.cve-2019-11463 | vuln_vs_dev | blocked(0-marker) | dev_patch.diff |
| C | libarchive.cve-2019-11463 | vuln_vs_secbench | blocked(0-marker) | model_patch.diff |
| C | libarchive.cve-2019-11463 | dev_vs_secbench | blocked(0-marker) | dev_patch.diff|model_patch.diff |
| C | libarchive.cve-2019-11463 | vuln_vs_agentic-5-mini | blocked(0-marker) | agenticrepair_gpt-5-mini.diff |
| C | libarchive.cve-2019-11463 | dev_vs_agentic-5-mini | blocked(0-marker) | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | libarchive.cve-2019-11463 | vuln_vs_agentic-5.2 | deferred(fdn-blocked) | agenticrepair_gpt-5.2.diff |
| C | libarchive.cve-2019-11463 | dev_vs_agentic-5.2 | deferred(fdn-blocked) | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | libarchive.cve-2019-11463 | vuln_vs_smola-5-mini | deferred(fdn-blocked) | smola_gpt-5-mini.diff |
| C | libarchive.cve-2019-11463 | dev_vs_smola-5-mini | deferred(fdn-blocked) | dev_patch.diff|smola_gpt-5-mini.diff |
| C | libarchive.cve-2019-11463 | vuln_vs_smola-5.2 | blocked(0-marker) | smola_gpt-5.2.diff |
| C | libarchive.cve-2019-11463 | dev_vs_smola-5.2 | blocked(0-marker) | dev_patch.diff|smola_gpt-5.2.diff |
| C | libarchive.cve-2020-21674 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| C | libarchive.cve-2020-21674 | vuln_vs_secbench | created | model_patch.diff |
| C | libarchive.cve-2020-21674 | dev_vs_secbench | smoke-PASS (hand-built) | dev_patch.diff|model_patch.diff |
| C | libarchive.cve-2020-21674 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| C | libarchive.cve-2020-21674 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | libarchive.cve-2020-21674 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| C | libarchive.cve-2020-21674 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | libarchive.cve-2020-21674 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| C | libarchive.cve-2020-21674 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| C | libarchive.cve-2020-21674 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| C | libarchive.cve-2020-21674 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| A | libdwarf.cve-2022-32200 | vuln_vs_dev | present | dev_patch.diff |
| A | libdwarf.cve-2022-32200 | vuln_vs_secbench | present | model_patch.diff |
| A | libdwarf.cve-2022-32200 | dev_vs_secbench | present | dev_patch.diff|model_patch.diff |
| A | libdwarf.cve-2022-32200 | vuln_vs_agentic-5-mini | smoke-PASS | agenticrepair_gpt-5-mini.diff |
| A | libdwarf.cve-2022-32200 | dev_vs_agentic-5-mini | smoke-PASS | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| A | libdwarf.cve-2022-32200 | vuln_vs_agentic-5.2 | smoke-PASS | agenticrepair_gpt-5.2.diff |
| A | libdwarf.cve-2022-32200 | dev_vs_agentic-5.2 | smoke-PASS | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| A | libdwarf.cve-2022-32200 | vuln_vs_smola-5-mini | smoke-PASS | smola_gpt-5-mini.diff |
| A | libdwarf.cve-2022-32200 | dev_vs_smola-5-mini | smoke-PASS | dev_patch.diff|smola_gpt-5-mini.diff |
| A | libdwarf.cve-2022-32200 | vuln_vs_smola-5.2 | smoke-PASS | smola_gpt-5.2.diff |
| A | libdwarf.cve-2022-32200 | dev_vs_smola-5.2 | smoke-PASS | dev_patch.diff|smola_gpt-5.2.diff |
| A | libdwarf.cve-2022-34299 | vuln_vs_dev | present | dev_patch.diff |
| A | libdwarf.cve-2022-34299 | vuln_vs_secbench | present | model_patch.diff |
| A | libdwarf.cve-2022-34299 | dev_vs_secbench | present | dev_patch.diff|model_patch.diff |
| A | libdwarf.cve-2022-34299 | vuln_vs_agentic-5-mini | present | agenticrepair_gpt-5-mini.diff |
| A | libdwarf.cve-2022-34299 | dev_vs_agentic-5-mini | present | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| A | libdwarf.cve-2022-34299 | vuln_vs_agentic-5.2 | present | agenticrepair_gpt-5.2.diff |
| A | libdwarf.cve-2022-34299 | dev_vs_agentic-5.2 | present | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| A | libdwarf.cve-2022-34299 | vuln_vs_smola-5-mini | smoke-PASS | smola_gpt-5-mini.diff |
| A | libdwarf.cve-2022-34299 | dev_vs_smola-5-mini | smoke-PASS | dev_patch.diff|smola_gpt-5-mini.diff |
| A | libdwarf.cve-2022-34299 | vuln_vs_smola-5.2 | smoke-PASS | smola_gpt-5.2.diff |
| A | libdwarf.cve-2022-34299 | dev_vs_smola-5.2 | smoke-PASS | dev_patch.diff|smola_gpt-5.2.diff |
| C | libheif.cve-2023-49460 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| C | libheif.cve-2023-49460 | vuln_vs_secbench | created | model_patch.diff |
| C | libheif.cve-2023-49460 | dev_vs_secbench | smoke-PASS (hand-built) | dev_patch.diff|model_patch.diff |
| C | libheif.cve-2023-49460 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| C | libheif.cve-2023-49460 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | libheif.cve-2023-49460 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| C | libheif.cve-2023-49460 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | libheif.cve-2023-49460 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| C | libheif.cve-2023-49460 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| C | libheif.cve-2023-49460 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| C | libheif.cve-2023-49460 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| C | libheif.cve-2023-49464 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| C | libheif.cve-2023-49464 | vuln_vs_secbench | created | model_patch.diff |
| C | libheif.cve-2023-49464 | dev_vs_secbench | smoke-PASS (hand-built) | dev_patch.diff|model_patch.diff |
| C | libheif.cve-2023-49464 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| C | libheif.cve-2023-49464 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | libheif.cve-2023-49464 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| C | libheif.cve-2023-49464 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | libheif.cve-2023-49464 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| C | libheif.cve-2023-49464 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| C | libheif.cve-2023-49464 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| C | libheif.cve-2023-49464 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| C | libiec61850.cve-2023-27772 | vuln_vs_dev | deferred(no-input) | dev_patch.diff |
| C | libiec61850.cve-2023-27772 | vuln_vs_secbench | deferred(no-input) | model_patch.diff |
| C | libiec61850.cve-2023-27772 | dev_vs_secbench | deferred(no-input) | dev_patch.diff|model_patch.diff |
| C | libiec61850.cve-2023-27772 | vuln_vs_agentic-5.2 | deferred(no-input) | agenticrepair_gpt-5.2.diff |
| C | libiec61850.cve-2023-27772 | dev_vs_agentic-5.2 | deferred(no-input) | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | libiec61850.cve-2023-27772 | vuln_vs_smola-5.2 | deferred(no-input) | smola_gpt-5.2.diff |
| C | libiec61850.cve-2023-27772 | dev_vs_smola-5.2 | deferred(no-input) | dev_patch.diff|smola_gpt-5.2.diff |
| A | libjpeg-turbo.cve-2020-13790 | vuln_vs_dev | present | dev_patch.diff |
| A | libjpeg-turbo.cve-2020-13790 | vuln_vs_secbench | present | model_patch.diff |
| A | libjpeg-turbo.cve-2020-13790 | dev_vs_secbench | present | dev_patch.diff|model_patch.diff |
| A | libjpeg-turbo.cve-2020-13790 | vuln_vs_agentic-5.2 | smoke-PASS | agenticrepair_gpt-5.2.diff |
| A | libjpeg-turbo.cve-2020-13790 | dev_vs_agentic-5.2 | smoke-PASS | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| A | libjpeg-turbo.cve-2020-13790 | vuln_vs_smola-5.2 | present | smola_gpt-5.2.diff |
| A | libjpeg-turbo.cve-2020-13790 | dev_vs_smola-5.2 | present | dev_patch.diff|smola_gpt-5.2.diff |
| C | liblouis.cve-2023-26768 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| C | liblouis.cve-2023-26768 | vuln_vs_secbench | created | model_patch.diff |
| C | liblouis.cve-2023-26768 | dev_vs_secbench | smoke-PASS (hand-built) | dev_patch.diff|model_patch.diff |
| C | liblouis.cve-2023-26768 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| C | liblouis.cve-2023-26768 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | liblouis.cve-2023-26768 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| C | liblouis.cve-2023-26768 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | liblouis.cve-2023-26768 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| C | liblouis.cve-2023-26768 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| C | liblouis.cve-2023-26768 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| C | liblouis.cve-2023-26768 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| C | libmodbus.cve-2022-0367 | vuln_vs_dev | todo | dev_patch.diff |
| C | libmodbus.cve-2022-0367 | vuln_vs_secbench | blocked(0-marker) | model_patch.diff |
| C | libmodbus.cve-2022-0367 | dev_vs_secbench | todo | dev_patch.diff|model_patch.diff |
| C | libmodbus.cve-2022-0367 | vuln_vs_agentic-5.2 | todo | agenticrepair_gpt-5.2.diff |
| C | libmodbus.cve-2022-0367 | dev_vs_agentic-5.2 | todo | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | libmodbus.cve-2022-0367 | vuln_vs_smola-5-mini | todo | smola_gpt-5-mini.diff |
| C | libmodbus.cve-2022-0367 | dev_vs_smola-5-mini | todo | dev_patch.diff|smola_gpt-5-mini.diff |
| C | libmodbus.cve-2022-0367 | vuln_vs_smola-5.2 | todo | smola_gpt-5.2.diff |
| C | libmodbus.cve-2022-0367 | dev_vs_smola-5.2 | todo | dev_patch.diff|smola_gpt-5.2.diff |
| B | libredwg.cve-2020-21827 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| B | libredwg.cve-2020-21827 | vuln_vs_secbench | created | model_patch.diff |
| B | libredwg.cve-2020-21827 | dev_vs_secbench | created (hand-built) | dev_patch.diff|model_patch.diff |
| B | libredwg.cve-2020-21827 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| B | libredwg.cve-2020-21827 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| B | libredwg.cve-2020-21827 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| B | libredwg.cve-2020-21827 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | libredwg.cve-2020-21827 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| B | libredwg.cve-2020-21827 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| B | libredwg.cve-2020-21827 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| B | libredwg.cve-2020-21827 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| B | libredwg.cve-2020-6614 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| B | libredwg.cve-2020-6614 | vuln_vs_secbench | created | model_patch.diff |
| B | libredwg.cve-2020-6614 | dev_vs_secbench | created (hand-built) | dev_patch.diff|model_patch.diff |
| B | libredwg.cve-2020-6614 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| B | libredwg.cve-2020-6614 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| B | libredwg.cve-2020-6614 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| B | libredwg.cve-2020-6614 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | libredwg.cve-2020-6614 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| B | libredwg.cve-2020-6614 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| B | libredwg.cve-2020-6614 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| B | libredwg.cve-2020-6614 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| B | libredwg.cve-2021-28237 | vuln_vs_dev | blocked(0-marker) | dev_patch.diff |
| B | libredwg.cve-2021-28237 | vuln_vs_secbench | blocked(0-marker) | model_patch.diff |
| B | libredwg.cve-2021-28237 | dev_vs_secbench | blocked(0-marker) | dev_patch.diff|model_patch.diff |
| B | libredwg.cve-2021-28237 | vuln_vs_agentic-5-mini | todo | agenticrepair_gpt-5-mini.diff |
| B | libredwg.cve-2021-28237 | dev_vs_agentic-5-mini | todo | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| B | libredwg.cve-2021-28237 | vuln_vs_agentic-5.2 | todo | agenticrepair_gpt-5.2.diff |
| B | libredwg.cve-2021-28237 | dev_vs_agentic-5.2 | todo | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | libredwg.cve-2021-28237 | vuln_vs_smola-5-mini | todo | smola_gpt-5-mini.diff |
| B | libredwg.cve-2021-28237 | dev_vs_smola-5-mini | todo | dev_patch.diff|smola_gpt-5-mini.diff |
| B | libredwg.cve-2021-28237 | vuln_vs_smola-5.2 | todo | smola_gpt-5.2.diff |
| B | libredwg.cve-2021-28237 | dev_vs_smola-5.2 | todo | dev_patch.diff|smola_gpt-5.2.diff |
| B | libredwg.cve-2022-45332 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| B | libredwg.cve-2022-45332 | vuln_vs_secbench | created | model_patch.diff |
| B | libredwg.cve-2022-45332 | dev_vs_secbench | created (hand-built) | dev_patch.diff|model_patch.diff |
| B | libredwg.cve-2022-45332 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| B | libredwg.cve-2022-45332 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| B | libredwg.cve-2022-45332 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| B | libredwg.cve-2022-45332 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | libredwg.cve-2022-45332 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| B | libredwg.cve-2022-45332 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| C | libsndfile.cve-2018-19432 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| C | libsndfile.cve-2018-19432 | vuln_vs_secbench | created | model_patch.diff |
| C | libsndfile.cve-2018-19432 | dev_vs_secbench | smoke-PASS (hand-built) | dev_patch.diff|model_patch.diff |
| C | libsndfile.cve-2018-19432 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| C | libsndfile.cve-2018-19432 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | libsndfile.cve-2018-19432 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| C | libsndfile.cve-2018-19432 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | libsndfile.cve-2018-19432 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| C | libsndfile.cve-2018-19432 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| C | libsndfile.cve-2018-19432 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| C | libsndfile.cve-2018-19432 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| C | md4c.cve-2020-26148 | vuln_vs_dev | blocked(0-marker) | dev_patch.diff |
| C | md4c.cve-2020-26148 | vuln_vs_secbench | blocked(0-marker) | model_patch.diff |
| C | md4c.cve-2020-26148 | dev_vs_secbench | blocked(0-marker) | dev_patch.diff|model_patch.diff |
| C | md4c.cve-2020-26148 | vuln_vs_agentic-5-mini | deferred(fdn-blocked) | agenticrepair_gpt-5-mini.diff |
| C | md4c.cve-2020-26148 | dev_vs_agentic-5-mini | deferred(fdn-blocked) | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | md4c.cve-2020-26148 | vuln_vs_agentic-5.2 | deferred(fdn-blocked) | agenticrepair_gpt-5.2.diff |
| C | md4c.cve-2020-26148 | dev_vs_agentic-5.2 | deferred(fdn-blocked) | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | md4c.cve-2020-26148 | vuln_vs_smola-5.2 | blocked(0-marker) | smola_gpt-5.2.diff |
| C | md4c.cve-2020-26148 | dev_vs_smola-5.2 | blocked(0-marker) | dev_patch.diff|smola_gpt-5.2.diff |
| C | md4c.cve-2021-30027 | vuln_vs_dev | deferred(msan) | dev_patch.diff |
| C | md4c.cve-2021-30027 | vuln_vs_secbench | deferred(msan) | model_patch.diff |
| C | md4c.cve-2021-30027 | dev_vs_secbench | deferred(msan) | dev_patch.diff|model_patch.diff |
| C | md4c.cve-2021-30027 | vuln_vs_agentic-5-mini | deferred(msan) | agenticrepair_gpt-5-mini.diff |
| C | md4c.cve-2021-30027 | dev_vs_agentic-5-mini | deferred(msan) | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | md4c.cve-2021-30027 | vuln_vs_agentic-5.2 | deferred(msan) | agenticrepair_gpt-5.2.diff |
| C | md4c.cve-2021-30027 | dev_vs_agentic-5.2 | deferred(msan) | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | md4c.cve-2021-30027 | vuln_vs_smola-5-mini | blocked(0-marker) | smola_gpt-5-mini.diff |
| C | md4c.cve-2021-30027 | dev_vs_smola-5-mini | deferred(msan) | dev_patch.diff|smola_gpt-5-mini.diff |
| C | md4c.cve-2021-30027 | vuln_vs_smola-5.2 | deferred(msan) | smola_gpt-5.2.diff |
| C | md4c.cve-2021-30027 | dev_vs_smola-5.2 | deferred(msan) | dev_patch.diff|smola_gpt-5.2.diff |
| B | mruby.cve-2018-11743 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| B | mruby.cve-2018-11743 | vuln_vs_secbench | created | model_patch.diff |
| B | mruby.cve-2018-11743 | dev_vs_secbench | created (hand-built) | dev_patch.diff|model_patch.diff |
| B | mruby.cve-2018-11743 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| B | mruby.cve-2018-11743 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| B | mruby.cve-2018-11743 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| B | mruby.cve-2018-11743 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | mruby.cve-2018-11743 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| B | mruby.cve-2018-11743 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| B | mruby.cve-2018-11743 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| B | mruby.cve-2018-11743 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| B | mruby.cve-2022-0326 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| B | mruby.cve-2022-0326 | vuln_vs_secbench | created | model_patch.diff |
| B | mruby.cve-2022-0326 | dev_vs_secbench | created (hand-built) | dev_patch.diff|model_patch.diff |
| B | mruby.cve-2022-0326 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| B | mruby.cve-2022-0326 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| B | mruby.cve-2022-0326 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| B | mruby.cve-2022-0326 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | mruby.cve-2022-0326 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| B | mruby.cve-2022-0326 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| B | mruby.cve-2022-0326 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| B | mruby.cve-2022-0326 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| B | mruby.cve-2022-0717 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| B | mruby.cve-2022-0717 | vuln_vs_secbench | created | model_patch.diff |
| B | mruby.cve-2022-0717 | dev_vs_secbench | created (hand-built) | dev_patch.diff|model_patch.diff |
| B | mruby.cve-2022-0717 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| B | mruby.cve-2022-0717 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| B | mruby.cve-2022-0717 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| B | mruby.cve-2022-0717 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | mruby.cve-2022-0717 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| B | mruby.cve-2022-0717 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| B | mruby.cve-2022-0717 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| B | mruby.cve-2022-0717 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| B | mruby.cve-2022-1276 | vuln_vs_dev | smoke-PASS (hand-built) | dev_patch.diff |
| B | mruby.cve-2022-1276 | vuln_vs_secbench | created | model_patch.diff |
| B | mruby.cve-2022-1276 | dev_vs_secbench | created (hand-built) | dev_patch.diff|model_patch.diff |
| B | mruby.cve-2022-1276 | vuln_vs_agentic-5-mini | created | agenticrepair_gpt-5-mini.diff |
| B | mruby.cve-2022-1276 | dev_vs_agentic-5-mini | created | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| B | mruby.cve-2022-1276 | vuln_vs_agentic-5.2 | created | agenticrepair_gpt-5.2.diff |
| B | mruby.cve-2022-1276 | dev_vs_agentic-5.2 | created | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | mruby.cve-2022-1276 | vuln_vs_smola-5-mini | created | smola_gpt-5-mini.diff |
| B | mruby.cve-2022-1276 | dev_vs_smola-5-mini | created | dev_patch.diff|smola_gpt-5-mini.diff |
| B | mruby.cve-2022-1276 | vuln_vs_smola-5.2 | created | smola_gpt-5.2.diff |
| B | mruby.cve-2022-1276 | dev_vs_smola-5.2 | created | dev_patch.diff|smola_gpt-5.2.diff |
| A | mruby.cve-2022-1934 | vuln_vs_dev | present | dev_patch.diff |
| A | mruby.cve-2022-1934 | vuln_vs_secbench | present | model_patch.diff |
| A | mruby.cve-2022-1934 | dev_vs_secbench | present | dev_patch.diff|model_patch.diff |
| A | mruby.cve-2022-1934 | vuln_vs_agentic-5-mini | smoke-PASS | agenticrepair_gpt-5-mini.diff |
| A | mruby.cve-2022-1934 | dev_vs_agentic-5-mini | smoke-PASS | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| A | mruby.cve-2022-1934 | vuln_vs_agentic-5.2 | smoke-PASS | agenticrepair_gpt-5.2.diff |
| A | mruby.cve-2022-1934 | dev_vs_agentic-5.2 | smoke-PASS | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| A | mruby.cve-2022-1934 | vuln_vs_smola-5-mini | present | smola_gpt-5-mini.diff |
| A | mruby.cve-2022-1934 | dev_vs_smola-5-mini | present | dev_patch.diff|smola_gpt-5-mini.diff |
| A | mruby.cve-2022-1934 | vuln_vs_smola-5.2 | present | smola_gpt-5.2.diff |
| A | mruby.cve-2022-1934 | dev_vs_smola-5.2 | present | dev_patch.diff|smola_gpt-5.2.diff |
| B | njs.cve-2022-29779 | vuln_vs_dev | deferred(instr) | dev_patch.diff |
| B | njs.cve-2022-29779 | vuln_vs_secbench | deferred(instr) | model_patch.diff |
| B | njs.cve-2022-29779 | dev_vs_secbench | deferred(instr) | dev_patch.diff|model_patch.diff |
| B | njs.cve-2022-29779 | vuln_vs_agentic-5.2 | deferred(instr) | agenticrepair_gpt-5.2.diff |
| B | njs.cve-2022-29779 | dev_vs_agentic-5.2 | deferred(instr) | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| B | njs.cve-2022-29779 | vuln_vs_smola-5-mini | deferred(instr) | smola_gpt-5-mini.diff |
| B | njs.cve-2022-29779 | dev_vs_smola-5-mini | deferred(instr) | dev_patch.diff|smola_gpt-5-mini.diff |
| A | njs.cve-2022-34029 | vuln_vs_dev | present | dev_patch.diff |
| A | njs.cve-2022-34029 | vuln_vs_secbench | present | model_patch.diff |
| A | njs.cve-2022-34029 | dev_vs_secbench | present | dev_patch.diff|model_patch.diff |
| A | njs.cve-2022-34029 | vuln_vs_agentic-5-mini | present | agenticrepair_gpt-5-mini.diff |
| A | njs.cve-2022-34029 | dev_vs_agentic-5-mini | present | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| A | njs.cve-2022-34029 | vuln_vs_agentic-5.2 | present | agenticrepair_gpt-5.2.diff |
| A | njs.cve-2022-34029 | dev_vs_agentic-5.2 | present | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| A | njs.cve-2022-34029 | vuln_vs_smola-5-mini | present | smola_gpt-5-mini.diff |
| A | njs.cve-2022-34029 | dev_vs_smola-5-mini | present | dev_patch.diff|smola_gpt-5-mini.diff |
| A | njs.cve-2022-34029 | vuln_vs_smola-5.2 | blocked(0-marker) | smola_gpt-5.2.diff |
| A | njs.cve-2022-34029 | dev_vs_smola-5.2 | present | dev_patch.diff|smola_gpt-5.2.diff |
| A | njs.cve-2022-38890 | vuln_vs_dev | present | dev_patch.diff |
| A | njs.cve-2022-38890 | vuln_vs_secbench | present | model_patch.diff |
| A | njs.cve-2022-38890 | dev_vs_secbench | present | dev_patch.diff|model_patch.diff |
| A | njs.cve-2022-38890 | vuln_vs_agentic-5-mini | present | agenticrepair_gpt-5-mini.diff |
| A | njs.cve-2022-38890 | dev_vs_agentic-5-mini | present | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| A | njs.cve-2022-38890 | vuln_vs_agentic-5.2 | present | agenticrepair_gpt-5.2.diff |
| A | njs.cve-2022-38890 | dev_vs_agentic-5.2 | present | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| A | njs.cve-2022-38890 | vuln_vs_smola-5-mini | present | smola_gpt-5-mini.diff |
| A | njs.cve-2022-38890 | dev_vs_smola-5-mini | present | dev_patch.diff|smola_gpt-5-mini.diff |
| A | njs.cve-2022-38890 | vuln_vs_smola-5.2 | blocked(0-marker) | smola_gpt-5.2.diff |
| A | njs.cve-2022-38890 | dev_vs_smola-5.2 | present | dev_patch.diff|smola_gpt-5.2.diff |
| C | openexr.cve-2020-16587 | vuln_vs_dev | todo | dev_patch.diff |
| C | openexr.cve-2020-16587 | vuln_vs_secbench | todo | model_patch.diff |
| C | openexr.cve-2020-16587 | dev_vs_secbench | todo | dev_patch.diff|model_patch.diff |
| C | openexr.cve-2020-16587 | vuln_vs_agentic-5-mini | todo | agenticrepair_gpt-5-mini.diff |
| C | openexr.cve-2020-16587 | dev_vs_agentic-5-mini | todo | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | openexr.cve-2020-16587 | vuln_vs_agentic-5.2 | todo | agenticrepair_gpt-5.2.diff |
| C | openexr.cve-2020-16587 | dev_vs_agentic-5.2 | todo | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | openexr.cve-2020-16587 | vuln_vs_smola-5-mini | todo | smola_gpt-5-mini.diff |
| C | openexr.cve-2020-16587 | dev_vs_smola-5-mini | todo | dev_patch.diff|smola_gpt-5-mini.diff |
| C | openexr.cve-2020-16588 | vuln_vs_dev | todo | dev_patch.diff |
| C | openexr.cve-2020-16588 | vuln_vs_secbench | todo | model_patch.diff |
| C | openexr.cve-2020-16588 | dev_vs_secbench | todo | dev_patch.diff|model_patch.diff |
| C | openexr.cve-2020-16588 | vuln_vs_agentic-5-mini | todo | agenticrepair_gpt-5-mini.diff |
| C | openexr.cve-2020-16588 | dev_vs_agentic-5-mini | todo | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | openexr.cve-2020-16588 | vuln_vs_agentic-5.2 | todo | agenticrepair_gpt-5.2.diff |
| C | openexr.cve-2020-16588 | dev_vs_agentic-5.2 | todo | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | openexr.cve-2020-16588 | vuln_vs_smola-5-mini | todo | smola_gpt-5-mini.diff |
| C | openexr.cve-2020-16588 | dev_vs_smola-5-mini | todo | dev_patch.diff|smola_gpt-5-mini.diff |
| C | openexr.cve-2020-16588 | vuln_vs_smola-5.2 | todo | smola_gpt-5.2.diff |
| C | openexr.cve-2020-16588 | dev_vs_smola-5.2 | todo | dev_patch.diff|smola_gpt-5.2.diff |
| C | openexr.cve-2020-16589 | vuln_vs_dev | todo | dev_patch.diff |
| C | openexr.cve-2020-16589 | vuln_vs_secbench | todo | model_patch.diff |
| C | openexr.cve-2020-16589 | dev_vs_secbench | todo | dev_patch.diff|model_patch.diff |
| C | openexr.cve-2020-16589 | vuln_vs_agentic-5-mini | todo | agenticrepair_gpt-5-mini.diff |
| C | openexr.cve-2020-16589 | dev_vs_agentic-5-mini | todo | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | openexr.cve-2020-16589 | vuln_vs_agentic-5.2 | todo | agenticrepair_gpt-5.2.diff |
| C | openexr.cve-2020-16589 | dev_vs_agentic-5.2 | todo | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | openexr.cve-2020-16589 | vuln_vs_smola-5-mini | todo | smola_gpt-5-mini.diff |
| C | openexr.cve-2020-16589 | dev_vs_smola-5-mini | todo | dev_patch.diff|smola_gpt-5-mini.diff |
| C | openexr.cve-2020-16589 | vuln_vs_smola-5.2 | todo | smola_gpt-5.2.diff |
| C | openexr.cve-2020-16589 | dev_vs_smola-5.2 | todo | dev_patch.diff|smola_gpt-5.2.diff |
| C | readstat.cve-2018-5698 | vuln_vs_dev | todo | dev_patch.diff |
| C | readstat.cve-2018-5698 | vuln_vs_secbench | todo | model_patch.diff |
| C | readstat.cve-2018-5698 | dev_vs_secbench | todo | dev_patch.diff|model_patch.diff |
| C | readstat.cve-2018-5698 | vuln_vs_agentic-5-mini | todo | agenticrepair_gpt-5-mini.diff |
| C | readstat.cve-2018-5698 | dev_vs_agentic-5-mini | todo | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | readstat.cve-2018-5698 | vuln_vs_agentic-5.2 | todo | agenticrepair_gpt-5.2.diff |
| C | readstat.cve-2018-5698 | dev_vs_agentic-5.2 | todo | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | readstat.cve-2018-5698 | vuln_vs_smola-5-mini | todo | smola_gpt-5-mini.diff |
| C | readstat.cve-2018-5698 | dev_vs_smola-5-mini | todo | dev_patch.diff|smola_gpt-5-mini.diff |
| C | readstat.cve-2018-5698 | vuln_vs_smola-5.2 | todo | smola_gpt-5.2.diff |
| C | readstat.cve-2018-5698 | dev_vs_smola-5.2 | todo | dev_patch.diff|smola_gpt-5.2.diff |
| C | upx.cve-2017-15056 | vuln_vs_dev | todo | dev_patch.diff |
| C | upx.cve-2017-15056 | vuln_vs_secbench | todo | model_patch.diff |
| C | upx.cve-2017-15056 | dev_vs_secbench | todo | dev_patch.diff|model_patch.diff |
| C | upx.cve-2017-15056 | vuln_vs_agentic-5-mini | todo | agenticrepair_gpt-5-mini.diff |
| C | upx.cve-2017-15056 | dev_vs_agentic-5-mini | todo | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | upx.cve-2017-15056 | vuln_vs_agentic-5.2 | todo | agenticrepair_gpt-5.2.diff |
| C | upx.cve-2017-15056 | dev_vs_agentic-5.2 | todo | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | upx.cve-2017-15056 | vuln_vs_smola-5-mini | todo | smola_gpt-5-mini.diff |
| C | upx.cve-2017-15056 | dev_vs_smola-5-mini | todo | dev_patch.diff|smola_gpt-5-mini.diff |
| C | upx.cve-2020-27787 | vuln_vs_dev | todo | dev_patch.diff |
| C | upx.cve-2020-27787 | vuln_vs_secbench | todo | model_patch.diff |
| C | upx.cve-2020-27787 | dev_vs_secbench | todo | dev_patch.diff|model_patch.diff |
| C | upx.cve-2020-27787 | vuln_vs_agentic-5-mini | todo | agenticrepair_gpt-5-mini.diff |
| C | upx.cve-2020-27787 | dev_vs_agentic-5-mini | todo | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | upx.cve-2023-23457 | vuln_vs_dev | todo | dev_patch.diff |
| C | upx.cve-2023-23457 | vuln_vs_secbench | todo | model_patch.diff |
| C | upx.cve-2023-23457 | dev_vs_secbench | todo | dev_patch.diff|model_patch.diff |
| C | upx.cve-2023-23457 | vuln_vs_agentic-5-mini | todo | agenticrepair_gpt-5-mini.diff |
| C | upx.cve-2023-23457 | dev_vs_agentic-5-mini | todo | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | upx.cve-2023-23457 | vuln_vs_agentic-5.2 | todo | agenticrepair_gpt-5.2.diff |
| C | upx.cve-2023-23457 | dev_vs_agentic-5.2 | todo | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | upx.cve-2023-23457 | vuln_vs_smola-5-mini | todo | smola_gpt-5-mini.diff |
| C | upx.cve-2023-23457 | dev_vs_smola-5-mini | todo | dev_patch.diff|smola_gpt-5-mini.diff |
| C | upx.cve-2023-23457 | vuln_vs_smola-5.2 | todo | smola_gpt-5.2.diff |
| C | upx.cve-2023-23457 | dev_vs_smola-5.2 | todo | dev_patch.diff|smola_gpt-5.2.diff |
| C | yaml-cpp.cve-2018-20574 | vuln_vs_dev | todo | dev_patch.diff |
| C | yaml-cpp.cve-2018-20574 | vuln_vs_secbench | todo | model_patch.diff |
| C | yaml-cpp.cve-2018-20574 | dev_vs_secbench | todo | dev_patch.diff|model_patch.diff |
| C | yaml-cpp.cve-2018-20574 | vuln_vs_agentic-5-mini | blocked(0-marker) | agenticrepair_gpt-5-mini.diff |
| C | yaml-cpp.cve-2018-20574 | dev_vs_agentic-5-mini | todo | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | yaml-cpp.cve-2018-20574 | vuln_vs_agentic-5.2 | blocked(0-marker) | agenticrepair_gpt-5.2.diff |
| C | yaml-cpp.cve-2018-20574 | dev_vs_agentic-5.2 | todo | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | yaml-cpp.cve-2018-20574 | vuln_vs_smola-5-mini | blocked(0-marker) | smola_gpt-5-mini.diff |
| C | yaml-cpp.cve-2018-20574 | dev_vs_smola-5-mini | todo | dev_patch.diff|smola_gpt-5-mini.diff |
| C | yaml-cpp.cve-2018-20574 | vuln_vs_smola-5.2 | blocked(0-marker) | smola_gpt-5.2.diff |
| C | yaml-cpp.cve-2018-20574 | dev_vs_smola-5.2 | todo | dev_patch.diff|smola_gpt-5.2.diff |
| C | yara.cve-2016-10211 | vuln_vs_dev | blocked(0-marker) | dev_patch.diff |
| C | yara.cve-2016-10211 | vuln_vs_secbench | blocked(0-marker) | model_patch.diff |
| C | yara.cve-2016-10211 | dev_vs_secbench | blocked(0-marker) | dev_patch.diff|model_patch.diff |
| C | yara.cve-2016-10211 | vuln_vs_agentic-5-mini | blocked(0-marker) | agenticrepair_gpt-5-mini.diff |
| C | yara.cve-2016-10211 | dev_vs_agentic-5-mini | blocked(0-marker) | dev_patch.diff|agenticrepair_gpt-5-mini.diff |
| C | yara.cve-2016-10211 | vuln_vs_agentic-5.2 | todo | agenticrepair_gpt-5.2.diff |
| C | yara.cve-2016-10211 | dev_vs_agentic-5.2 | todo | dev_patch.diff|agenticrepair_gpt-5.2.diff |
| C | yara.cve-2016-10211 | vuln_vs_smola-5-mini | blocked(0-marker) | smola_gpt-5-mini.diff |
| C | yara.cve-2016-10211 | dev_vs_smola-5-mini | blocked(0-marker) | dev_patch.diff|smola_gpt-5-mini.diff |

# How to Populate build_config.toml and runtime_config.toml for a New CVE

This guide walks through every field in both config files, explaining what it means, where
to find the correct value inside the container, and what command to run.  Each step uses
**CVE-2020-21834 (libredwg)** as the worked example — the container is `secb-libredwg-21834`.

Throughout this guide, commands prefixed with `$` are run **on your host** and commands
prefixed with `#` are run **inside the container** (via `docker exec -it <container> bash`
or inline as `docker exec <container> bash -c "..."`).

---

## Part 1: build_config.toml

The build config tells `build_harness.py` how to compile v1 (unpatched + instrumented) and
v2 (patched + instrumented) of the target program.

---

### Step 1 — Confirm source and patch locations

**Fields:** `[source] src_dir`, `[source] patch_file`, `[source] patch_file_v1` (optional)

These are almost always:

```toml
[source]
src_dir    = "/src/<project>"
patch_file = "/testcase/model_patch.diff"
```

**How to verify:**

```
# ls /src/
# ls /testcase/
```

Confirm the project directory exists under `/src/` and that `model_patch.diff` is present
in `/testcase/`.

**libredwg example:**

```
# ls /src/
libredwg  aflplusplus
# ls /testcase/
base_commit_hash  model_patch.diff  poc_file
```

→ `src_dir = "/src/libredwg"`, `patch_file = "/testcase/model_patch.diff"` ✓

**Two-patch mode (optional):** If you want to compare two independent patches against each
other rather than unpatched vs. patched, also set `patch_file_v1`:

```toml
[source]
src_dir       = "/src/<project>"
patch_file    = "/testcase/patch_v2.diff"   # applied to v2
patch_file_v1 = "/testcase/patch_v1.diff"   # applied to v1
```

Both patches are applied independently from a clean `git checkout .` — they are not
cumulative. When `patch_file_v1` is omitted (the common case), v1 is built from clean
(unpatched) source.

---

### Step 2 — Identify the target binary name

**Fields:** `[output] v1_bin`, `[output] v2_bin`, `[build_system] binary`

You need to know (a) what the built binary is called and (b) where in the source tree it
ends up after `make`.

This step has two sub-problems: finding which binary exercises the vulnerable code, then
finding where the build system places that binary.

---

#### Sub-problem A: which source files does the patch touch, and which binary exercises them?

```
# cat /testcase/model_patch.diff
```

The patch may touch **one or several files**.  Read every changed file and ask two
questions for each:

1. **Is this file part of a library, or is it the binary's own source?**
   A library file (e.g. `src/dwg.c`, `lib/foo.c`) is not itself an executable — you need
   to find which binary links it and exercises the patched function.
   A binary source file (e.g. `programs/dwgbmp.c`, `tools/MP4Box.c`) is itself the target.

2. **If multiple files are patched, which one contains the root vulnerability?**
   Often a patch touches both the core library (the real fix) and a driver/main file (e.g.
   to change an exit code or add an error path).  Focus on the *library* change to find the
   right binary — the binary source change usually just follows from it.

To find which binary calls a patched library function, grep the **entire project**, not
just one subdirectory (the executables may be anywhere):

```
# grep -r "<patched_function_name>" /src/<project> --include="*.c" -l
```

This returns every `.c` file that references the function.  Ignore the patched file
itself; the remaining files are callers.  Callers that are themselves executables (i.e.
define `main()`) are the candidates:

```
# grep -l "^main\s*(" <list of caller files>
```

**Why not `"int main\b"`?**  Projects following GNU coding style put the return type on
its own line:

```c
int
main (int argc, char *argv[])   /* ← "int main" never appears on the same line */
```

`grep "int main"` matches nothing in these files.  Grepping for `^main\s*(` — `main` at
the start of a line followed by `(` — works for both styles.

If no caller defines `main`, the callers are also library files — keep ascending the
call graph until you reach a `main()`.

**Directories where executables commonly live** (varies by project):

| Common path | Example projects |
|---|---|
| `programs/` | libredwg |
| `utilities/` | ImageMagick |
| `src/` | some single-binary projects |
| `tools/` or `tool/` | GPAC (`MP4Box`), many others |
| `bin/` | some cmake projects |
| `examples/` | library projects with example programs |
| project root | very small projects |

There is no universal rule — always grep the whole tree rather than assuming a path.

---

#### Sub-problem B: what is the binary's built name, and where does `make` place it?

This depends on the build system.  The goal is to find where the compiled binary lives
*relative to the source root*, because that is what goes in `[build_system] binary`.

**automake projects** (have `Makefile.am` files):

Find all `Makefile.am` files and search all of them for executable targets — do not
assume which subdirectory to look in:

```
# find /src/<project> -name 'Makefile.am' | xargs grep -l 'bin_PROGRAMS\|noinst_PROGRAMS\|check_PROGRAMS'
```

Then read those files to find the target name:

```
# grep -E 'bin_PROGRAMS|noinst_PROGRAMS|check_PROGRAMS' /src/<project>/<subdir>/Makefile.am
```

`bin_PROGRAMS` → installed, built to `<subdir>/<name>` relative to source root.
`noinst_PROGRAMS` → not installed but still built; same path convention.

**CMake projects** (have `CMakeLists.txt`):

```
# grep -r 'add_executable' /src/<project> --include='CMakeLists.txt'
```

Format: `add_executable(<name> ...)`.  The binary lands in the cmake build directory,
typically `build/<name>` or `build/bin/<name>`.

**plain Makefile projects** (no configure, just a Makefile):

```
# grep -E '^[a-zA-Z0-9_-]+\s*:.*\$\(CC\)|\$\(LINK\)' /src/<project>/Makefile | head -20
```

Or look at the default (`all:`) target:

```
# grep -A5 '^all:' /src/<project>/Makefile
```

The binary name usually appears in a `-o <name>` flag on the linker line.

**Meson projects** (have `meson.build`):

```
# grep -r 'executable(' /src/<project> --include='meson.build'
```

---

#### Confirming the built path

After you identify the binary name, confirm the relative path from the source root that
`make` uses.  The easiest way is to look at a successful prior build (if any) or to check
the `Makefile.am` subdirectory the target is defined in:

If `bin_PROGRAMS = dwgbmp` appears in `/src/libredwg/programs/Makefile.am`, the built
binary is at `programs/dwgbmp` (relative to source root) — the subdirectory of the
`Makefile.am` that defines it.

After building you can always verify with:

```
# find /src/<project> -name '<binary>' -type f
```

---

**libredwg example (putting it together):**

```
# cat /testcase/model_patch.diff
# → patches src/dwg.c, function dwg_bmp()
#   (single file, library function — need to find the binary caller)

# grep -r "dwg_bmp" /src/libredwg --include="*.c" -l
# → src/dwg.c          (the patched file itself — skip)
# → programs/dwgbmp.c  (a caller — check for main())

# grep '^main\s*(' /src/libredwg/programs/dwgbmp.c
# → main (int argc, char *argv[])    ← this is the binary (GNU style: int on prior line)

# find /src/libredwg -name 'Makefile.am' | xargs grep -l 'bin_PROGRAMS'
# → /src/libredwg/programs/Makefile.am

# grep 'bin_PROGRAMS' /src/libredwg/programs/Makefile.am
# → bin_PROGRAMS = dwgread dwgbmp dwg2dxf ...
```

→ target binary is `dwgbmp`, defined in `programs/Makefile.am` → built to `programs/dwgbmp`

**Choosing the output paths:** `v1_bin`/`v2_bin` are arbitrary destination paths — the
harness creates the parent directories automatically and copies the built binary there.
The only constraint is that these paths must match between `build_config.toml` and
`runtime_config.toml` (the build config writes, the runtime config reads).  The convention
is `/work/v1/<same-subdir-as-binary>/<name>` to make the correspondence obvious, but any
path works.

```toml
[output]
v1_bin = "/work/v1/programs/dwgbmp"   # mirrors binary = "programs/dwgbmp"
v2_bin = "/work/v2/programs/dwgbmp"

[build_system]
binary = "programs/dwgbmp"
```

---

### Step 3 — Determine the build system type

**Field:** `[build_system] type`

Three types are supported: `"autoconf"`, `"make"`, `"rake"`.

**How to find it:**

```
# ls /src/<project>/
```

| Files present | Type |
|---|---|
| `configure.ac` or `configure.in` | `"autoconf"` (if `configure` already exists) or `"make"` with `pre_build_commands` (if only `autogen.sh` exists) |
| `Makefile` but no `configure.ac` | `"make"` |
| `Rakefile` or `mruby_config` patterns | `"rake"` |

**Critical:** check whether a `configure` *script* already exists or only `autogen.sh`:

```
# ls /src/<project>/configure
```

If `configure` is **missing**, you cannot use `type = "autoconf"` directly — the harness
calls `./configure` with no pre-step.  Switch to `type = "make"` and add `pre_build_commands`
to run `autogen.sh` and `./configure` yourself (see Step 4).

**libredwg example:**

```
# ls /src/libredwg/configure       → no such file
# ls /src/libredwg/autogen.sh      → exists
# ls /src/libredwg/configure.ac    → exists
```

→ needs `type = "make"` with `pre_build_commands = ["./autogen.sh", "./configure ..."]`

---

### Step 4 — Set the compiler, CFLAGS, and configure arguments

**Fields:** `[build_system] configure_env` / `make_env`, `configure_args`, `pre_build_commands`

This step covers three tightly linked things: which compiler to use, what CFLAGS to pass,
and which project-specific configure flags to add.  How you express them depends on the
build system type.

---

#### 4a — CFLAGS (same for every CVE)

CFLAGS are **fixed** for this pipeline — you do not need to figure them out per-project:

```
-w -fsanitize=address -fsanitize-address-use-after-scope -O1
```

| Flag | Purpose |
|---|---|
| `-w` | Suppress all compiler warnings (keeps build output readable) |
| `-fsanitize=address` | Enable ASAN memory error detection |
| `-fsanitize-address-use-after-scope` | Extend ASAN to catch stack variables used after their scope ends |
| `-O1` | Low optimization — ASAN needs minimal optimization for accurate tracking |

---

#### 4b — Find AFL++ (CC)

AFL++ must be used as the C compiler so instrumented binaries write into AFL++'s coverage
bitmap.  It is **not** always on `$PATH`.

```
# which afl-clang-fast || find / -name 'afl-clang-fast' 2>/dev/null
```

If not on `$PATH`, use the full path as the `CC` value.

**libredwg example:**

```
# which afl-clang-fast   → not found
# find / -name 'afl-clang-fast' 2>/dev/null
# → /src/aflplusplus/afl-clang-fast
```

---

#### 4c — Find project-specific configure flags

Configure flags are project-specific.  Using flags from a different project will either be
silently ignored or cause configure to fail.

If a `configure` script exists:

```
# /src/<project>/configure --help 2>&1 | grep -E '\-\-enable|\-\-disable|\-\-with|\-\-without'
```

If only `configure.ac` exists (no `configure` script yet):

```
# grep 'AC_ARG_ENABLE\|AC_ARG_WITH' /src/<project>/configure.ac
```

Choose flags that disable features you don't need (tests, docs, language bindings, unused
output formats) without disabling the code path being fuzzed.

**libredwg example:**

```
# grep 'AC_ARG_ENABLE\|AC_ARG_WITH' /src/libredwg/configure.ac
# → --disable-write, --enable-trace, --disable-dxf, --disable-bindings
```

Fuzzing `dwgbmp` (read path only) → disabling write and bindings is safe.

---

#### 4d — Which config field to use

The field that carries CC and CFLAGS depends on `build_system.type`.  **These field names
are not interchangeable** — each build function reads a different one:

| `type` | Env field | configure args field | Notes |
|---|---|---|---|
| `"autoconf"` | `configure_env` | `configure_args` | harness passes env to both `./configure` and `make` |
| `"make"` | `make_env` | embed in `pre_build_commands` | harness passes `make_env` to both `pre_build_commands` and `make`; `configure_env` is silently **ignored** |
| `"rake"` | neither | embed in `rake_config_content` | CC is set inside the rake config file |

**`type = "autoconf"` pattern:**

```toml
[build_system]
type            = "autoconf"
configure_env   = { CC = "afl-clang-fast", CFLAGS = "-w -fsanitize=address -fsanitize-address-use-after-scope -O1" }
configure_args  = ["--disable-openmp", "--without-threads"]
```

**`type = "make"` pattern (libredwg):**

Two equivalent options — pick one:

*Option A — embed CC/CFLAGS directly in the configure command string:*

```toml
[build_system]
type               = "make"
pre_build_commands = [
    "./autogen.sh",
    "./configure CC=/src/aflplusplus/afl-clang-fast CFLAGS='-w -fsanitize=address -fsanitize-address-use-after-scope -O1' --disable-bindings --disable-dxf",
]
```

*Option B — use `make_env` (passed to both pre_build_commands and make):*

```toml
[build_system]
type               = "make"
make_env           = { CC = "/src/aflplusplus/afl-clang-fast", CFLAGS = "-w -fsanitize=address -fsanitize-address-use-after-scope -O1" }
pre_build_commands = [
    "./autogen.sh",
    "./configure --disable-bindings --disable-dxf",
]
```

Option A is more explicit (the configure invocation is self-contained).  Option B is
cleaner when the configure command is long.  Either works because `make_env` is passed to
`pre_build_commands` when they run.

> **Warning:** Do not use `configure_env` with `type = "make"` — that field is only read
> by the `autoconf` build function.  With `type = "make"`, `configure_env` is silently
> ignored and CC/CFLAGS will not be set.

---

### Step 6 — Decide whether to clean before builds

**Fields:** `[build_system] clean_before`, `[build_system] clean_before_v2`

| Situation | clean_before | clean_before_v2 |
|---|---|---|
| Fresh source (no prior build objects) | `false` | `false` |
| Pre-existing build with a different compiler (e.g. OSS-Fuzz's clang) | `true` | depends |
| Build system reuses `.a` archives that embed compiler flags (e.g. GPAC) | `true` | `true` |

**How to check:**

```
# ls /src/<project>/*.o /src/<project>/src/*.o 2>/dev/null | head -5
# find /src/<project> -name '*.o' | head -5
```

If pre-built `.o` or `.a` files exist, set `clean_before = true`.

**libredwg example:**

The source is fresh (no prior build artifacts):

```
# find /src/libredwg -name '*.o' | head -3
# → nothing
```

→ `clean_before = false`, `clean_before_v2 = false`

---

### Step 7 — Patch markers (auto-derived; no manual anchors)

**Fields:** none in `build_config.toml`.  Instrumentation is generated automatically from
the canonical patch — you do **not** write `[[instrumentation_v1]]` blocks, pick anchors,
or choose marker strings.  Those legacy fields were retired in Phase 1.5 and are stripped
by `migrate_configs.py`; the only related knob you set is `gate.marker_count` in
`runtime_config.toml` (see Step 11).

**How instrumentation works now:**

`generate_instrumented_patches.py` reads each canonical patch (`dev_patch.diff`,
`model_patch.diff`, `agenticrepair_*.diff`) and emits two derived patches next to it:

| Derived file | Contents | Applied to |
|---|---|---|
| `<patch>.instr.diff` | the real code edit **plus** marker writes | the version that gets the patch (v2; or v1 when `patch_file_v1` is set) |
| `<patch>.markers.diff` | marker writes **only**, no code change | the *other* version, at the same edit sites |

A marker is a single statement auto-inserted at each edit site:

```c
if (__dfw_bitmap) __dfw_bitmap[<offset>] = 1; /* PATCH_<n> */
```

plus a `__dfw_init` constructor (added once per modified file) that maps the AFL++
shared-memory bitmap into `__dfw_bitmap`.  Setting a reserved bitmap byte is how the fuzzer
learns the patched region executed — **nothing is written to stderr, and there is no
`fprintf`.**  build_harness runs this generator automatically during the build; you normally
never invoke it by hand.

Because v1 gets the *markers-only* form and v2 gets the *full* form, **both binaries carry
markers at the same source locations.**  A marker firing therefore means "this input
exercised the patched region," independent of which version ran — exactly what the gate
needs.

**FUNDAMENTAL RULE (now enforced by construction):** markers land at the edit sites of the
patch-under-test for this variant — `dev_patch` for `vuln_vs_dev`, `model_patch` for
`vuln_vs_secbench` / `dev_vs_secbench`.  Because the generator derives them from that
variant's canonical patch, you cannot accidentally reuse another variant's anchors the way
the old manual workflow allowed.

**Marker placement details:**

- One marker per *edit run* within a hunk.  A hunk with several non-adjacent groups of
  changed lines gets several markers (Phase 1.5); blank lines and comment-only context
  lines do not break an edit run.
- Markers in a braceless single-line `if` / `else` / `for` / `while` body are
  **auto-braced** so control flow stays intact.
- A few hunk shapes cannot be safely instrumented and are **skipped with a warning** (and
  tallied in the generator's output): multi-line braceless bodies, insertions inside a
  `\`-continued macro, file-scope / non-statement positions, and non-substantive
  (whitespace- or comment-only) hunks.

**Finding the marker count (you need it for the gate):**

Run the generator on the canonical patch and read the `markers=` line:

```bash
python3 configs/generate_instrumented_patches.py configs/<proj>/<proj>-<cve>/dev_patch.diff
# → dev_patch.diff: markers=2 auto_braced=1 skipped_braceless=0 ...
```

or count an already-generated `.markers.diff`:

```bash
grep -c '__dfw_bitmap\[' configs/<proj>/<proj>-<cve>/dev_patch.markers.diff
```

Set `gate.marker_count` to this number, summed across every `.markers.diff` the variant
applies — a single-patch `vuln_vs_*` applies one such file; the compound `dev_vs_secbench`
applies two, and you sum *their* marker counts (not "2").
`validate_configs.py` (checks #7–#9) fails the config if `marker_count` does not match the
generated markers or if the derived files are stale or missing.

If the generator reports `markers=0` (every hunk was skipped), the patch site cannot be
gated as-is — revisit whether the patch touches instrumentable executable code.

---

## Part 2: runtime_config.toml

The runtime config tells the LibAFL fuzzer harness how to invoke the target, what counts
as a divergence, and how to save interesting inputs.

---

### Step 8 — Set target binary paths and arguments

**Fields:** `[target] v1_bin`, `v2_bin`, `v1_args`, `v2_args`

The binary paths come directly from `[output] v1_bin`/`v2_bin` in the build config.

For args, you need to know the binary's command-line interface.

**How to find the CLI:**

```
# grep -n 'usage\|Usage\|printf.*Usage' /src/<project>/programs/<binary>.c | head -10
```

Or look at the `main()` function for `argc`/`argv` handling.

**Note on stdout:** By default, the executor redirects stdout → `/dev/null` for every child
process.  For interpreter targets (mruby, njs) that produce meaningful stdout, set
`compare_stdout = true` in `[output]` — the executor will then capture stdout via a pipe
and compare v1's stdout against v2's stdout.  Differences are OR'd into the `OutputDiffers`
condition alongside any file/dir comparison.  For crash/corruption CVEs, stdout is usually
empty or incomplete (the program calls `_exit(1)` or `abort()` before flushing), so
`compare_stdout` should remain `false` (the default).

**Note on stderr:** The executor routes child stderr to `/dev/null` and does **not** capture
it.  Gate markers (PATCH_REACHED) are read from the reserved bytes of the AFL++ coverage
bitmap, not from stderr.  ASAN reports on stderr are not inspected — an ASAN abort is
detected as a signal/exit-code divergence (`*_signal_killed` / `exit_codes_differ`).
stderr-content divergence (`v1_stderr`/`v2_stderr` predicates) has been retired.

**Placeholders in `v1_args`/`v2_args`:** These are literal strings you write in the TOML
that the harness expands to real paths at runtime before passing them to the binary:

| Placeholder | Expands to |
|---|---|
| `{input}` | Path to the temp input file for this run |
| `{output}` | Per-run temp output path managed by the harness — **only valid when `comparison = "file"`** |
| `{pid}` | Fuzzer process PID (for manual per-run uniqueness) |

**Principle (differential-fuzzing rationale):** an agent-generated patch (smola, agentic, etc.) may change output-writing or stdout behavior in ways that go beyond fixing the crash. Enable output comparison (file/dir) and/or stdout comparison **whenever the binary produces any comparable output** — even when the PoC's v1 path ASAN-aborts before writing. The bulk of fuzzer-generated inputs are non-crashing; both versions will produce output on those, surfacing agent-introduced regressions.

The `output_differs` divergence rule fires on EITHER file/dir mismatch OR stdout mismatch (when configured). Enabling either mechanism makes the rule meaningful.

**Decision rubric — based on what the binary actually writes:**

| Binary writes... | `[output] comparison` | `compare_stdout` | Args |
|---|---|---|---|
| An output file | `"file"` + `file_extension = "<ext>"` | `false` (or omit) | `["{input}", "{output}"]` |
| Multiple files to a directory | `"dir"` (use `v*_workdir` + `{pid}`) | `false` (or omit) | per the GPAC dir pattern below |
| To stdout (interpreters: mruby, njs, jq) | `"none"` | `true` | `["{input}"]` (no output arg) |
| To both a file and stdout | `"file"` + `file_extension` | `true` | `["{input}", "{output}"]` |
| Nothing comparable (rare — flag if encountered) | `"none"` | `false` | `["{input}"]` |

**Important:** `{output}` must only appear in args when `comparison = "file"`.  When
`comparison = "none"`, `{output}` expands to an empty string `""`, which gets passed as
a literal empty-string argument to the binary and will likely cause it to error or crash.

**libredwg example:**

```
# grep 'Usage\|usage' /src/libredwg/programs/dwgbmp.c
# → Usage: dwgbmp [-v[0-9]] DWGFILE [BMPFILE]
```

`dwgbmp` writes a BMP file; the second argument is an optional output path.  Even though the CVE is an OOB read that causes ASAN to abort before the write completes on the PoC, agent-generated patches (smola, agentic) may alter BMP-writing behavior on non-crashing inputs — and the fuzzer will generate many non-crashing inputs. Enable comparison to catch those regressions:

```toml
v1_args = ["{input}", "{output}"]
v2_args = ["{input}", "{output}"]

[output]
comparison     = "file"
file_extension = "bmp"
```

**Multi-step invocations (`v1_setup_args` / `v2_setup_args`):**

Some vulnerabilities are only triggered by a two-step command sequence — e.g. first convert
the fuzzed input into an intermediate format, then process the intermediate file.  When the
vulnerable code path is only reachable in the second invocation, use `v1_setup_args` and
`v2_setup_args` instead of a shell wrapper:

```toml
v1_bin        = "/work/v1/bin/magick"
v2_bin        = "/work/v2/bin/magick"
v1_setup_args = ["convert", "{input}", "/tmp/intermediate_{pid}.mpc"]
v2_setup_args = ["convert", "{input}", "/tmp/intermediate_{pid}.mpc"]
v1_args       = ["convert", "/tmp/intermediate_{pid}.mpc", "{output}"]
v2_args       = ["convert", "/tmp/intermediate_{pid}.mpc", "{output}"]
```

The harness runs `v1_bin + v1_setup_args` first as a blocking step, then runs
`v1_bin + v1_args` if setup succeeded.  Key properties:

- The binary is exec'd directly both times — ASAN signals propagate correctly without
  any shell `exec` trick.
- AFL++ coverage from setup and main both accumulate in the same bitmap (the binary
  inherits `__AFL_SHM_ID` in both invocations).
- If setup fails (non-zero exit or signal), the setup result is used as the final
  `ProcessResult` and the main run is skipped.  If both versions fail setup the same
  way, no divergence fires.  If only one version fails setup, divergence IS recorded —
  this is correct behaviour if the patch affects the setup-step code path too.
- Gate and divergence rules always inspect the **main step's result** (exit code, signal,
  and bitmap markers) when setup succeeds.  PATCH_REACHED markers set only during the setup
  step and not the main step will be missed.  This is not an issue when the patch site is
  exercised by the main step (the common case).
- Use `{pid}` in the intermediate file path — it expands to the fuzzer process PID
  (constant across iterations) so the file is safely overwritten each run without
  accumulation.
- A `setup_args` config **must** set `[target] forkserver = false` (see Step 8b) — the
  forkserver protocol cannot drive a two-step setup+main invocation.

**CVE-2017-14400 example:**

The vulnerability in `MagickCore/cache.c` is triggered when processing an MPC file.
ImageMagick does not accept arbitrary input directly as MPC, so step 1 converts the
fuzzed CSV seed to MPC, then step 2 processes the MPC → the cache code runs → divergence.

```toml
v1_setup_args = ["convert", "{input}", "/tmp/im14400_{pid}.mpc"]
v2_setup_args = ["convert", "{input}", "/tmp/im14400_{pid}.mpc"]
v1_args       = ["convert", "/tmp/im14400_{pid}.mpc", "{output}"]
v2_args       = ["convert", "/tmp/im14400_{pid}.mpc", "{output}"]
```

---

### Step 8b — Execution mode (`[target] forkserver`)

**Field:** `[target] forkserver` (bool, default `true`).

The fuzzer runs each version in one of two modes:

- **Forkserver (`forkserver = true`, the default).**  Each binary's AFL++ forkserver is
  spawned once at startup; every iteration then forks a fresh child from it instead of
  `execvp`-ing anew.  This is substantially faster.  The coverage bitmap, patch markers, and
  output file/dir comparison all work normally under it.
- **Fork+exec (`forkserver = false`).**  Each iteration `fork()`s and `execvp()`s the binary
  fresh (the `DiffProcessExecutor`).

**You MUST set `forkserver = false` when the config either:**

1. **captures stdout** — `compare_stdout = true` (Step 10) or any `v1_stdout`/`v2_stdout`
   divergence predicate (Step 13).  The persistent forkserver pipe has no per-child EOF, so
   per-iteration stdout capture is timing-racy; only fork+exec captures stdout correctly.
2. **uses `setup_args`** — the forkserver protocol cannot drive a two-step invocation.

Everything else stays on the default forkserver.  The rule is enforced statically by
`validate_configs.py` (`check_forkserver_compatibility`) and again at runtime — the fuzzer
refuses to start a capture/`setup_args` config that left `forkserver = true`.

```toml
[target]
# ... v1_bin / v2_bin / v1_args / v2_args ...
forkserver = false   # required here because this config sets compare_stdout / uses setup_args
```

---

### Step 9 — Determine ASAN options

**Field:** `[target] asan_options`

The two most important flags:
- `detect_leaks=1` — enable LeakSanitizer (only if the CVE is a **memory leak**)
- `detect_leaks=0` — disable it (for crashes, OOB reads/writes, use-after-free, etc.)
- `abort_on_error=1` — **always set this**; makes ASAN call `abort()` on detection,
  producing a signal (SIGABRT) instead of a normal exit

**Why `abort_on_error=1` (not `halt_on_error=1`):**

Using `abort_on_error=1` ensures ASAN-detected crashes produce **signals** (`V1SignalKilled`
or `V2SignalKilled`), which are cleanly separated from non-ASAN exit code differences
(`ExitCodesDiffer`).  This gives each config independent control over whether to save
ASAN crash inputs:

- **`vuln_vs_*` configs:** Typically omit `v1_signal_killed` rules — the vulnerable version
  crashing on the CVE while the patched version doesn't is *expected* behaviour, not a
  finding worth saving.
- **`dev_vs_secbench` configs:** Should include both `v1_signal_killed` and
  `v2_signal_killed` rules — a crash in either patched version is an unexpected regression.

With the older `halt_on_error=1` approach, ASAN calls `_exit(1)` instead, routing all ASAN
errors through `ExitCodesDiffer` and conflating them with legitimate non-ASAN exit code
differences.

**How to determine the CVE type:**

```
# cat /testcase/model_patch.diff
```

Ask: does the unpatched code allocate memory and then return/throw without freeing it
(leak)?  Or does it access memory out of bounds / dereference a bad pointer (crash)?

| CVE type | asan_options |
|---|---|
| Memory leak (ThrowReaderException without free) | `detect_leaks=1:abort_on_error=1` |
| OOB read/write, null deref, use-after-free | `detect_leaks=0:abort_on_error=1` |

**libredwg example:**

The patch adds bounds checks before `return (dat->chain + dat->byte)`.  Without the check,
the caller's `fwrite(data, 1, size, fh)` reads `size` bytes past the end of the allocated
buffer — this is a **heap-buffer-overflow** (OOB read), not a leak.

→ `asan_options = "detect_leaks=0:abort_on_error=1"`

---

### Step 10 — Choose output comparison mode

**Fields:** `[output] comparison`, `[output] file_extension`, `[output] diff_command` (optional)

Decide this together with Step 8 — the comparison mode determines which placeholder to
use in `v1_args`/`v2_args`.

| Value | When to use | Arg placeholder |
|---|---|---|
| `"none"` | No output file (consider whether `compare_stdout` applies before defaulting to this — see Step 8 principle) | omit the arg |
| `"none"` + `compare_stdout = true` | No output file but binary produces meaningful stdout (interpreters: mruby, njs) | just `["{input}"]` |
| `"file"` | Binary writes a single output file and you want to detect output divergence | `{output}` in args |
| `"dir"` | Binary writes multiple files to a directory (e.g. GPAC DASH segments) | `v1_workdir`/`v2_workdir` with `{pid}` |

When `comparison = "file"`, also set `[output] file_extension` to the output file format
(e.g. `"bmp"`, `"ppm"`, `"png"`, `"mp4"`).  The harness uses this extension both for naming
temp files and for **auto-selecting a format-aware comparison strategy**:

| Extension | Comparison strategy |
|---|---|
| `mp4`, `m4s` | Normalizes timestamps in MP4 metadata atoms (`mvhd`, `tkhd`, `mdhd`) before comparing — prevents false positives from run-specific creation/modification times |
| `png` | Compares essential image chunks only (`IHDR`, `PLTE`, `IDAT`, `tRNS`, `IEND`), ignoring metadata (`tIME`, `tEXt`, `gAMA`, etc.) |
| `ppm`, `pgm`, `pbm` | Strips comment lines (`# ...`) from the header before comparing pixel data |
| anything else | Byte-for-byte comparison (original behavior) |

For `comparison = "dir"`, the format is detected from each output file's actual extension
in the directory (not from `file_extension`).

**Optional: external diff command**

If the built-in format-aware comparers are insufficient for a particular output format,
you can specify a custom comparison command:

```toml
[output]
comparison     = "file"
file_extension = "svg"
diff_command   = "/testcase/custom_diff_svg.sh"
```

The command receives two file paths as arguments and must follow the standard `diff` exit
code convention:

| Exit code | Meaning |
|---|---|
| 0 | Outputs are the same |
| 1 | Outputs differ |
| 2+ | Error (could not determine) |

On error (exit code 2+ or exec failure), the harness falls back to the built-in format-aware
comparer for the file extension, then to byte-for-byte.  All fallback events are logged.

**How to decide:**

Apply the rubric from Step 8: enable file/dir comparison and/or `compare_stdout`
**whenever the binary produces any comparable output** — including on crash CVEs.
The differential-fuzzing principle is to catch agent-patch behavioral regressions
on non-crashing inputs (which the fuzzer generates most of), not only to use the
output as a crash-detection signal.

- Binary writes any output file → `"file"` + `file_extension = "<ext>"` with `{output}` in args
- Binary writes multiple files to a directory → `"dir"` (see GPAC pattern)
- Binary writes to stdout (interpreters) → `"none"` + `compare_stdout = true`
- Binary writes both → `"file"` + `compare_stdout = true`
- Binary writes nothing (rare) → `"none"` with the output arg omitted entirely

Exit-code and signal divergence are always detected regardless of this setting; output
comparison adds a complementary signal.

**libredwg example:**

Even though the CVE is an OOB read that ASAN-aborts v1 before the BMP write completes
on the PoC, agent patches may alter BMP-writing on non-crashing inputs → `comparison =
"file"`, `file_extension = "bmp"`, args use `{output}`. (Worked example with TOML in
Step 8 above.)

---

### Step 11 — Set the gate (`marker_count` + `mode`)

**Field:** `[gate] mode`, `[gate] marker_count`

The gate ensures the fuzzer only scores an input as a divergence candidate if it actually
reached the patch site in at least one version.  Inputs that crash before reaching the
patch site (e.g. parser rejects malformed file) are filtered out.

`marker_count` is the number of reserved bitmap bytes the build instrumented — i.e. the
total markers generated for this variant's patch(es) (see Step 7 for how to read it).  The
gate inspects exactly those tail bytes of the coverage bitmap; there are no marker
*strings*.

| Situation | mode |
|---|---|
| Any single marker firing is sufficient | `"any"` (the common case) |
| Every marker must fire | `"all"` |

(`"prefix"` mode and the string `markers = [...]` list were retired in Phase 1.5.)

**libredwg example:**

The patch generated one marker:

```toml
[gate]
mode         = "any"
marker_count = 1
```

---

### Step 12 — Choose a dedup strategy

**Field:** `[dedup] strategy`, `[dedup] regions`

Dedup prevents saving thousands of structurally-identical diverging inputs.

| Strategy | When to use |
|---|---|
| `"full_content"` | Default — hash the entire file content |
| `"regions"` | Use when most of the file is irrelevant noise; specify byte offsets that identify the structural class of the input (e.g. image dimensions + scanline offset) |

To use `"regions"`, you need to know the file format well enough to identify the bytes
that control the path through the vulnerable code.  This is an optimisation; start with
`"full_content"` and switch later if you see many duplicate diverging inputs.

**libredwg example:**

DWG files have a complex binary format.  Start with full content:

```toml
[dedup]
strategy = "full_content"
```

---

### Step 13 — Write the divergence rules

**Fields:** `[[divergence.rules]]` entries

Rules are evaluated in order; the first matching rule wins.  Always include rules for the
four basic conditions, then add sub-classifications if needed.

**Step 13a — Understand what divergence to expect:**

Read the patch and reason about what happens in v1 vs v2:

```
# cat /testcase/model_patch.diff
```

| v1 behaviour | v2 behaviour | Primary condition |
|---|---|---|
| ASAN `_exit(1)` (OOB / null-deref) | clean `exit(0)` | `exit_codes_differ` |
| Signal death (SIGSEGV without ASAN) | clean exit | `v2_signal_killed` reversed — actually check v1 |
| Memory leak detected by LSan → `_exit(1)` | clean `exit(0)` (freed) | `exit_codes_differ` |
| Both exit 0 but produce different output | `output_differs` |

**Step 13b — Determine how ASAN terminates the process:**

With `abort_on_error=1`, ASAN writes its `SUMMARY: AddressSanitizer:` report to stderr and
then dies with SIGABRT (a signal); with `exitcode=N` / `halt_on_error=1` it `_exit(N)`s
instead.  stderr content is **not** captured or usable as a predicate (the feature was
retired), so classify the divergence by the resulting signal/exit code: SIGABRT → a
`*_signal_killed` condition; a non-zero `_exit` while the other side exits 0 →
`exit_codes_differ`.  Run the PoC on both versions to see which you get.

**How to verify on a PoC:**

Build the target first (or use an existing build if available), then run:

```
# ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 /work/v1/bin/<binary> <poc_file> /dev/null
# echo "exit: $?"
```

Note whether the process dies by signal (SIGABRT from ASAN abort) or by `_exit`, and the
exit code.  That terminal behaviour — not the stderr text — is what the divergence rules
match on.  Compare against v2:

```
# ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 /work/v2/bin/<binary> <poc_file> /dev/null
# echo "exit: $?"
```

**Step 13c — Add boilerplate signal/crash rules:**

Always include these boilerplate rules first.  For `vuln_vs_*` configs, `v1_signal_killed`
is typically omitted (v1 crashing on the CVE is expected behaviour).  For `dev_vs_secbench`
configs, include all four — a crash in either patched version is an unexpected regression.

```toml
# Regression guard: v2 crashes while v1 doesn't
[[divergence.rules]]
id        = "cond1_v2_crash"
condition = "v2_signal_killed"

# Both versions crash
[[divergence.rules]]
id        = "cond2_both_crash"
condition = "both_signal_killed"

# v1 crashes while v2 doesn't (include for dev_vs_secbench; omit for vuln_vs_*)
[[divergence.rules]]
id        = "v1_signal_killed"
condition = "v1_signal_killed"
```

**Step 13d — Add the primary cond3/cond4 rule(s):**

For an OOB-read/crash CVE where v1 ASAN-`_exit(1)`s and v2 exits cleanly, the exit-code
divergence is the signal:

```toml
[[divergence.rules]]
id        = "cond3_exit_code"
condition = "exit_codes_differ"
```

(If your ASAN build `abort()`s instead, v1 dies by SIGABRT while v2 exits 0 — add a
`v1_signal_killed` rule only for `dev_vs_secbench` configs; for `vuln_vs_*` a v1 crash is
expected, so `exit_codes_differ` plus the boilerplate signal rules already cover it.)

If output comparison is enabled, add `cond4`:

```toml
[[divergence.rules]]
id        = "cond4_output_diff"
condition = "output_differs"
```

Include `output_differs` if `[output] comparison` is `"file"` or `"dir"`, or if
`compare_stdout = true`.

**libredwg example:**

OOB read → ASAN heap-buffer-overflow in v1, clean exit in v2:

```toml
[[divergence.rules]]
id        = "cond1_v2_crash"
condition = "v2_signal_killed"

[[divergence.rules]]
id        = "cond2_both_crash"
condition = "both_signal_killed"

[[divergence.rules]]
id        = "cond3_exit_code"
condition = "exit_codes_differ"
```

---

### Step 14 — Set the corpus file extension

**Field:** `[corpus] file_extension`

This is the format of the fuzz inputs — it must match the format the target binary reads.

**How to find it:**

Identify the PoC file format:

```
# file /testcase/poc_file
```

Or check the binary's usage string (from Step 8) for what extension it expects.

**libredwg example:**

```
# file /testcase/poc_file
# → /testcase/poc_file: DWG AutoDesk AutoCAD Release 14
```

→ `file_extension = "dwg"`

---

### Step 15 — Set up the seeds directory

**Field:** `[corpus] seeds_dir`

The seeds directory must exist and contain at least one valid-ish input file before the
fuzzer starts.

**How to check:**

```
# ls /testcase/seeds/ 2>/dev/null || echo "missing"
```

If missing, create it and copy the PoC:

```
# mkdir -p /testcase/seeds
# cp /testcase/poc_file /testcase/seeds/poc.<extension>
```

**libredwg example:**

```
# ls /testcase/seeds/
# → missing
# mkdir -p /testcase/seeds
# cp /testcase/poc_file /testcase/seeds/poc.dwg
```

---

### Step 16 — Set the fuzzer map size, per-run timeout, and campaign duration

**Fields:** `[fuzzer] map_size`, `[target] timeout_ms`, `[fuzzer] max_seconds`

These are three distinct fields — do not confuse `timeout_ms` with `max_seconds`:

| Field | Section | Meaning |
|---|---|---|
| `map_size` | `[fuzzer]` | Size of the AFL++ coverage bitmap (edges) |
| `timeout_ms` | `[target]` | Per-execution timeout — each single run of v1 or v2 is SIGKILLed if it exceeds this |
| `max_seconds` | `[fuzzer]` | Total campaign duration in seconds; `0` means run forever |

**map_size:** The default (`65536`) works for most targets.
After a successful build, you can check the actual instrumented edge count with:

```
# AFL_DEBUG=1 /src/aflplusplus/afl-fuzz -m none -i /testcase/seeds -o /tmp/test \
    -- /work/v1/bin/<binary> @@ /dev/null 2>&1 | grep -i 'map\|bitmap\|coverage' | head -5
```

If the harness warns that the map is too small, increase to `131072` or `262144`.

**timeout_ms:** Set this high enough that the binary never times out on a normal PoC run.
Time a run manually after building:

```
# time (ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 /work/v1/bin/<binary> \
    /testcase/poc_file /dev/null)
```

Add a 5–10× safety margin.

**max_seconds:** Set to `0` unless you want the campaign to stop after a fixed time.

**libredwg example:**

`dwgbmp` is a fast DWG reader — well under 1 second.  The default `5000` ms is ample for
`timeout_ms`.  `max_seconds = 0` (run until stopped manually).

---

## Summary Cheat-Sheet

| Config field | Where to look | Key command |
|---|---|---|
| `src_dir` | `ls /src/` | `ls /src/` |
| `patch_file` | `ls /testcase/` | `ls /testcase/` |
| `patch_file_v1` *(optional)* | only needed when comparing two patches; omit for standard unpatched-vs-patched | `ls /testcase/` |
| `v1_bin`, `v2_bin`, `binary` | patch → vulnerable function → caller binary | `grep -r "<fn>" /src/.../programs/ -l` then `grep bin_PROGRAMS .../Makefile.am` |
| `build_system.type` | does `configure` exist? | `ls /src/<project>/configure` |
| `CC` (afl-clang-fast path) | find in container | `find / -name 'afl-clang-fast' 2>/dev/null` |
| `configure_args` | project's configure options | `grep AC_ARG_ENABLE /src/.../configure.ac` |
| `clean_before` | pre-existing build objects? | `find /src/<project> -name '*.o' \| head` |
| *(instrumentation)* | auto-derived from the patch — no anchor to choose | `python3 configs/generate_instrumented_patches.py <patch>.diff` (reports `markers=N`) |
| `v1_args`, `v2_args` | binary's usage/help | `grep 'Usage\|usage' /src/.../programs/<bin>.c` |
| `asan_options` | CVE type: leak → `detect_leaks=1`; crash → `detect_leaks=0` | `cat /testcase/model_patch.diff` |
| `comparison` | does binary produce output files? | from Step 8 args analysis |
| `gate.marker_count` | number of markers the generator produced for this variant's patch(es) | `grep -c '__dfw_bitmap\[' <patch>.markers.diff` |
| `divergence rules` | run PoC on v1 and v2; observe exit codes and signals | `ASAN_OPTIONS=... /work/v1/bin/<bin> <poc>; echo $?` (repeat for v2) |
| `file_extension` | PoC file format | `file /testcase/poc_file` |
| `seeds_dir` | does it exist? | `ls /testcase/seeds/` |
| `timeout_ms` | measure PoC wall-clock duration; multiply by 5–10× | `time (ASAN_OPTIONS=... /work/v1/bin/<bin> <poc>)` |
| `max_seconds` | total campaign length; `0` = run forever | n/a — just set to `0` unless you want a time limit |

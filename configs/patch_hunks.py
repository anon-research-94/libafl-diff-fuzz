"""Shared diff-parsing and substantive-hunk predicates.

Used by:
  - configs/generate_instrumented_patches.py — produces .instr.diff / .markers.diff
  - configs/validate_configs.py — check_hunk_coverage and staleness check
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class DiffLine:
    kind: str        # ' ', '+', or '-'
    content: str     # the line without the leading kind char, without trailing newline


@dataclass
class Hunk:
    file_path: str           # relative path from repo root (b-side of `diff --git a/X b/X`)
    pre_start: int           # line number in pre-patch file (1-indexed)
    pre_count: int
    post_start: int
    post_count: int
    body: list[DiffLine] = field(default_factory=list)
    # The per-file `index <sha>..<sha> [<mode>]` line if present in the
    # source diff.  Preserved on each hunk so serializers can re-emit it for
    # `git apply --3way` blob lookup (matters for compound builds where the
    # source has already been modified by a prior patch).  All hunks from the
    # same file get the same index line.
    index_line: str | None = None


_HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_FILE_HEADER = re.compile(r"^\+\+\+ b/(.+)$")
_FILE_HEADER_DEVNULL = re.compile(r"^\+\+\+ /dev/null\s*$")
_DIFF_GIT_HEADER = re.compile(r"^diff --git ")
_INDEX_HEADER = re.compile(r"^index [0-9a-f]+\.\.[0-9a-f]+(?:\s+\d+)?\s*$")


def parse_unified_diff(text: str) -> list[Hunk]:
    """Parse a unified diff into a flat list of Hunk objects.

    Tolerates `--recount`-style hunks (header line counts may be wrong; we use
    actual line counts in the body for our purposes, not the header).
    """
    hunks: list[Hunk] = []
    current_file: str | None = None
    current_index_line: str | None = None
    current_hunk: Hunk | None = None

    for raw in text.splitlines():
        # `diff --git a/X b/X` marks a new file boundary.  Reset current_hunk
        # so that the upcoming `--- a/X` line (which starts with `-`) does not
        # get misinterpreted as a removed-line in the prior hunk's body.  Also
        # reset the captured index line so it doesn't leak across files.
        if _DIFF_GIT_HEADER.match(raw):
            current_hunk = None
            current_index_line = None
            continue

        if _INDEX_HEADER.match(raw):
            # Capture `index aaa..bbb [mode]` between `diff --git` and `+++`.
            current_index_line = raw
            continue

        m = _FILE_HEADER.match(raw)
        if m:
            current_file = m.group(1)
            current_hunk = None
            continue

        # `+++ /dev/null` marks a file deletion.  There is no destination file
        # to instrument, so suppress all hunks until the next `diff --git`
        # boundary by clearing current_file.  Skipping a hunk with no current
        # file is safe (we just `continue` past the header).
        if _FILE_HEADER_DEVNULL.match(raw):
            current_file = None
            current_hunk = None
            continue

        m = _HUNK_HEADER.match(raw)
        if m:
            if current_file is None:
                # Either we haven't seen a +++ line yet, or the destination is
                # /dev/null (file deletion).  Silently drop the hunk in either
                # case — deletions are not instrumentable, and pre-+++ hunks
                # are malformed diffs we'd rather tolerate than crash on.
                continue
            pre_start = int(m.group(1))
            pre_count = int(m.group(2)) if m.group(2) is not None else 1
            post_start = int(m.group(3))
            post_count = int(m.group(4)) if m.group(4) is not None else 1
            current_hunk = Hunk(
                file_path=current_file,
                pre_start=pre_start, pre_count=pre_count,
                post_start=post_start, post_count=post_count,
                index_line=current_index_line,
            )
            hunks.append(current_hunk)
            continue

        if current_hunk is None:
            continue  # diff headers / blank gaps

        if not raw:
            current_hunk.body.append(DiffLine(kind=" ", content=""))
        elif raw[0] in " +-":
            current_hunk.body.append(DiffLine(kind=raw[0], content=raw[1:]))
        # '\' lines like "\ No newline at end of file" — ignore

    return hunks


# Extensions whose hunks are treated as non-executable for instrumentation.
# Headers carry struct/typedef/macro changes, not control flow.  Inline funcs
# in headers exist; we accept the false-negative trade-off.  Build-system and
# documentation extensions are also excluded.
NON_EXECUTABLE_EXTENSIONS = frozenset({
    ".h", ".hpp", ".hh", ".hxx",
    ".in", ".am", ".ac", ".m4",
    ".md", ".rst", ".txt",
    ".json", ".toml", ".yaml", ".yml",
})

# Path fragments that mark a file as test-only.  Upstream patches frequently
# include test additions alongside the fix; we don't want to instrument tests.
# Mirrors validate_configs.py's TEST_PATH_FRAGMENTS.
_TEST_PATH_FRAGMENTS = (
    "/test/", "/tests/",
    "_test.c", "_test.cc", "_test.cpp", "_test.cxx",
    "test_", "_unittest", "/spec/",
)


def is_non_executable_file(path: str) -> bool:
    """Return True for files whose hunks should not be instrumented.

    Coarse pre-filter (matches validate_configs.py's is_skippable_hunk behavior):
      - Non-executable file extensions (headers, build system, docs) — case-insensitive
      - Files under test directories or with test-naming patterns
        (/test/, /tests/, /spec/, _test.<ext>, test_, _unittest)
    """
    p = path.replace("\\", "/")
    p_lc = p.lower()
    # Prepend / so leading "test/" matches "/test/" fragment
    norm = "/" + p_lc if not p_lc.startswith("/") else p_lc
    if any(frag in norm for frag in _TEST_PATH_FRAGMENTS):
        return True
    # Extension check (case-insensitive via Path().suffix.lower())
    suffix = Path(p).suffix.lower()
    if suffix in NON_EXECUTABLE_EXTENSIONS:
        return True
    return False


def strip_c_comments(lines: list[str]) -> list[str]:
    """Strip C-style line and block comments from a sequence of source lines.

    Tracks block-comment state across lines (so multi-line `/* ... */` works).
    Respects string and char literals (so `//` inside `"..."` is not a comment).

    Returns a new list of strings, same length as input.
    """
    out: list[str] = []
    in_block = False
    for line in lines:
        result_chars: list[str] = []
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            nxt = line[i + 1] if i + 1 < n else ""
            if in_block:
                if ch == "*" and nxt == "/":
                    in_block = False
                    i += 2
                else:
                    i += 1
            else:
                if ch == "/" and nxt == "/":
                    # Line comment: skip rest of line
                    break
                if ch == "/" and nxt == "*":
                    in_block = True
                    i += 2
                    continue
                if ch in ('"', "'"):
                    # Consume string/char literal verbatim
                    quote = ch
                    result_chars.append(ch)
                    i += 1
                    while i < n:
                        c2 = line[i]
                        result_chars.append(c2)
                        i += 1
                        if c2 == "\\" and i < n:
                            # Escape: consume next char too
                            result_chars.append(line[i])
                            i += 1
                            continue
                        if c2 == quote:
                            break
                    continue
                result_chars.append(ch)
                i += 1
        out.append("".join(result_chars))
    return out


def _normalize_whitespace(s: str) -> str:
    """Collapse all whitespace runs to a single space; strip ends."""
    return " ".join(s.split())


def is_substantive_hunk(hunk: Hunk) -> bool:
    """Decide whether a hunk contains a real semantic change to executable code.

    Returns False for:
      - hunks in non-executable files (headers, build system, tests, docs)
      - pure-whitespace changes (re-indentation, etc.)
      - pure-comment changes (doc updates)
      - line moves where pre/post normalized sequences are identical (rare;
        this is the over-conservative case, see spec — actual line moves
        produce different sequences in pre/post order so they are detected)

    Returns True for genuine code changes: additions, removals, modifications,
    re-orderings.
    """
    if is_non_executable_file(hunk.file_path):
        return False

    pre_lines: list[str] = []   # context + '-' lines, in hunk order
    post_lines: list[str] = []  # context + '+' lines, in hunk order
    for dl in hunk.body:
        if dl.kind == " ":
            pre_lines.append(dl.content)
            post_lines.append(dl.content)
        elif dl.kind == "-":
            pre_lines.append(dl.content)
        elif dl.kind == "+":
            post_lines.append(dl.content)

    pre_stripped = strip_c_comments(pre_lines)
    post_stripped = strip_c_comments(post_lines)

    pre_norm = [_normalize_whitespace(s) for s in pre_stripped]
    post_norm = [_normalize_whitespace(s) for s in post_stripped]

    # Drop empty lines from both sequences before comparing — a pure-whitespace
    # change that adds a blank line shouldn't be substantive.
    pre_nonempty = [s for s in pre_norm if s]
    post_nonempty = [s for s in post_norm if s]

    return pre_nonempty != post_nonempty


_BRACELESS_CTRL = re.compile(
    # Use `.*` (greedy) for the parenthesized parts so nested parens like
    # `if (foo(x))` and `if (type == (Image *) NULL)` are matched.  The
    # trailing `\s*$` anchor prevents over-matching past the closing `)`.
    r"^\s*(\}\s*)?("
    r"if\s*\(.*\)"
    r"|else\s+if\s*\(.*\)"
    r"|for\s*\(.*\)"
    r"|while\s*\(.*\)"
    r"|else"
    r"|do"
    r")\s*$"
)


def _line_starts_braceless_block(stripped_line: str) -> bool:
    """True if the (comment-stripped) line is a control-flow statement that
    does not open a brace.  Used to detect the braceless-if edge case where
    inserting a marker would silently break compilation semantics."""
    return _BRACELESS_CTRL.match(stripped_line) is not None


# Subset of _BRACELESS_CTRL that we know how to safely auto-brace.  Excludes
# `else`, `else if`, and `do` because their preceding context interacts with
# adjacent control structures in ways that make brace insertion risky.
#
# For `else`: an open `{` here could be confused with starting a new compound
# statement after the closing `}` of the matching `if` arm; the new `{` might
# need to live before `else`, not after it.
# For `do`: the `while (...)` trailer expects the body to be a single
# statement that ends with `;`; inserting a `{ ... }` block forces us to know
# where `while (...)` is, which may not be in the hunk's context window.
_AUTO_BRACE_CTRL = re.compile(
    # Use `.*` for nested-paren tolerance (e.g., `if (foo(x))`).  Trailing
    # `\s*$` anchor prevents over-matching past the closing `)`.
    r"^\s*("
    r"if\s*\(.*\)"
    r"|for\s*\(.*\)"
    r"|while\s*\(.*\)"
    r")\s*$"
)


def _line_is_auto_braceable(stripped_line: str) -> bool:
    """True if the (comment-stripped) line is a control statement we know how
    to safely auto-brace.  Subset of braceless statements — excludes `else`,
    `else if`, `do` which need more careful handling (see _AUTO_BRACE_CTRL)."""
    return _AUTO_BRACE_CTRL.match(stripped_line) is not None


def _find_preceding_context_line(hunk: Hunk, from_index: int) -> str | None:
    """Return the most-recent non-blank, non-comment context (` `) line above
    `from_index` in `hunk.body`, comment-stripped (but NOT whitespace-
    normalized — callers may want the indentation).  Returns None if no such
    line exists in the hunk's context window."""
    for back in range(from_index - 1, -1, -1):
        dl = hunk.body[back]
        if dl.kind != " ":
            continue
        stripped = strip_c_comments([dl.content])[0]
        if _normalize_whitespace(stripped):
            return stripped
    return None


def _find_preceding_context_line_raw(hunk: Hunk, from_index: int) -> str | None:
    """Like `_find_preceding_context_line` but returns the RAW line content
    (no comment-stripping, no whitespace normalization).

    Used to detect tokens whose meaning depends on appearing exactly at the
    end of the source line — in particular, `\\` as a multi-line continuation
    in a `#define` macro definition.  Comment-stripping would discard a
    trailing `// ...` and might leave a misleading-looking tail; we want the
    bytes as they appear in the file.
    """
    for back in range(from_index - 1, -1, -1):
        dl = hunk.body[back]
        if dl.kind != " ":
            continue
        if dl.content.strip():
            return dl.content
    return None


# Safe-ending tokens that reliably mark a complete statement or block
# boundary in C/C++.  See plans/2026-06-01-pick-marker-insertion-design.md §4
# Check 1 (allowlist).
_SAFE_PRECEDING_ENDINGS = (";", "}", "*/", ":", "{")

# Lines that close a preprocessor conditional.  Code AFTER a `#endif` is
# unconditional, so a marker placed there compiles regardless of preprocessor
# flag state.  Without this, Phase 1 backward walk would reject the position
# right after `#endif` (since `#endif` doesn't end with any allowlist char)
# and walk INTO the conditional looking for a safe ending — landing markers
# inside `#ifdef`/`#endif` blocks where they only compile when the flag is set.
#
# Note: `#else`/`#elif` are NOT safe — they open a new conditional branch
# and code right after them is still conditionally compiled.
_PREPROCESSOR_ENDIF_RE = re.compile(r'^\s*#\s*endif\b')


def _preceding_ending_is_safe(line: str) -> bool:
    """Return True iff `line` (a preceding context line) ends with a token
    that indicates a complete statement or block boundary in C/C++ after
    trailing comment removal.  Empty-after-stripping is NOT safe — that
    means we have no positive evidence of a boundary."""
    # Strip trailing // line comment
    s = re.sub(r"\s*//.*$", "", line)
    # If the remaining text ends with */ (block-comment close), that itself is
    # a safe boundary — check before stripping it away.
    if s.rstrip().endswith("*/"):
        return True
    # Strip trailing /* ... */ block comment (single-line only — multi-line
    # block comments are already filtered out at the find-preceding-line layer)
    s = re.sub(r"\s*/\*.*?\*/\s*$", "", s).rstrip()
    if not s:
        return False
    # #endif closes a preprocessor conditional — anything after is unconditional.
    if _PREPROCESSOR_ENDIF_RE.match(s):
        return True
    return s.endswith(_SAFE_PRECEDING_ENDINGS)


def _paren_depth_at(hunk: Hunk, idx: int) -> int:
    """Count open `(`/`[` minus close `)`/`]` across hunk body lines 0..idx-1.
    String literals, char literals, and C-style comments are skipped.

    Lines are processed in body order regardless of kind — context (` `),
    additions (`+`), and removals (`-`) all contribute, because we want the
    paren state as it would be SEEN at insertion time when both pre- and
    post-patch views render the marker's surroundings.

    Known limitation: raw string literals (`R"(...)"`) are not handled and
    will mis-count.  See design §4 Check 2 edge cases.
    """
    depth = 0
    in_block_comment = False
    for i in range(idx):
        line = hunk.body[i].content
        j = 0
        L = len(line)
        in_string = False
        in_char = False
        while j < L:
            c = line[j]
            # Block comment handling — spans lines via the outer flag.
            if in_block_comment:
                if c == "*" and j + 1 < L and line[j + 1] == "/":
                    in_block_comment = False
                    j += 2
                    continue
                j += 1
                continue
            # String literal: skip until closing quote (handle \" escape)
            if in_string:
                if c == "\\" and j + 1 < L:
                    j += 2
                    continue
                if c == '"':
                    in_string = False
                j += 1
                continue
            # Char literal: skip until closing quote
            if in_char:
                if c == "\\" and j + 1 < L:
                    j += 2
                    continue
                if c == "'":
                    in_char = False
                j += 1
                continue
            # Open block comment
            if c == "/" and j + 1 < L and line[j + 1] == "*":
                in_block_comment = True
                j += 2
                continue
            # Line comment — rest of this line is dead
            if c == "/" and j + 1 < L and line[j + 1] == "/":
                break
            # Open string / char
            if c == '"':
                in_string = True
                j += 1
                continue
            if c == "'":
                in_char = True
                j += 1
                continue
            # Count parens/brackets
            if c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            j += 1
    return depth


# Matches a line that opens a switch block: `switch (...) {` with optional
# leading/trailing whitespace.  Uses a non-greedy `.*?` to allow nested
# parentheses inside the switch expression (e.g. `switch (mrb_type(obj)) {`).
# K&R style with `{` on the next line is handled separately below.
_SWITCH_OPEN_RE = re.compile(r'^\s*switch\s*\(.*\)\s*\{\s*$')

# Matches `switch (...)` WITHOUT a brace — used for the K&R style where
# the `{` is on the following line.
_SWITCH_OPEN_NO_BRACE_RE = re.compile(r'^\s*switch\s*\(.*\)\s*$')

# Matches a line that is just `{` (optional whitespace) — the second half
# of a K&R-style switch opening.
_LONE_OPEN_BRACE_RE = re.compile(r'^\s*\{\s*$')

# Matches `case <expr>:` or `default:` (allowing whitespace, but the colon
# must be present).  Only one label per line — the rare `case A: case B:`
# fall-through on a single line is fine since either match suffices.
_CASE_LABEL_RE = re.compile(r'^\s*(case\s+.+:|default\s*:)')


def _is_switch_no_mans_land(hunk: Hunk, idx: int) -> bool:
    """Return True iff the candidate position at body index `idx` falls
    between a `switch (...) {` line and the first `case`/`default:` label —
    a region of C dead code where statements are syntactically valid but
    unreachable (control jumps from switch directly to the matching case).

    Handles two switch-opening styles:
      - Single-line: `switch (expr) {` (one body line)
      - K&R / multi-line: `switch (expr)` on one line, `{` on the next

    Walks backward from idx to find the most-recent non-blank context line.
    If that line (or the line + one-up for K&R style) opens a switch, then
    walks forward looking for a case/default label between the switch open
    and idx.  If no label is found, idx is in the no-man's-land.
    """
    # Find the most-recent non-blank context line preceding idx.
    preceding_idx = None
    for i in range(idx - 1, -1, -1):
        dl = hunk.body[i]
        if dl.kind != " ":
            continue
        if _normalize_whitespace(dl.content):
            preceding_idx = i
            break
    if preceding_idx is None:
        return False
    preceding_content = hunk.body[preceding_idx].content

    # Determine the switch-open position (start of the body region the
    # picker is asking about).  May be `preceding_idx` (single-line style)
    # or one line earlier (K&R style where the `{` is alone on its line).
    switch_open_idx = None
    if _SWITCH_OPEN_RE.match(preceding_content):
        switch_open_idx = preceding_idx
    elif _LONE_OPEN_BRACE_RE.match(preceding_content):
        # Look one context line further back for `switch (...)` without brace.
        for j in range(preceding_idx - 1, -1, -1):
            dl = hunk.body[j]
            if dl.kind != " ":
                continue
            if _normalize_whitespace(dl.content):
                if _SWITCH_OPEN_NO_BRACE_RE.match(dl.content):
                    switch_open_idx = preceding_idx  # use brace line as the boundary
                break
    if switch_open_idx is None:
        return False
    # Look at every line strictly between switch_open_idx and idx for a case label.
    for i in range(switch_open_idx + 1, idx):
        if _CASE_LABEL_RE.match(hunk.body[i].content):
            return False
    return True


# Matches a line that is itself a complete unconditional control-flow transfer
# statement.  When such a line precedes a candidate marker position, the
# marker is unreachable (the transfer always fires before reaching the marker).
#
# Patterns:
#   goto <identifier>;
#   return [expression];
#   break;
#   continue;
#   throw [expression];                       (C++)
#   longjmp(env, val);
#   abort();
#   exit(code);
#   __builtin_unreachable();
#
# Word boundaries (`\b`) on `goto`, `return`, `throw` prevent matching
# identifiers like `goto_label_foo()` or `return_value()`.
_UNCONDITIONAL_TRANSFER_RE = re.compile(
    r'^\s*('
    r'goto\s+\w+\s*;'
    r'|return\b[^;]*;'
    r'|break\s*;'
    r'|continue\s*;'
    r'|throw\b[^;]*;'
    r'|longjmp\s*\([^)]*\)\s*;'
    r'|abort\s*\(\s*\)\s*;'
    r'|exit\s*\([^)]*\)\s*;'
    r'|__builtin_unreachable\s*\(\s*\)\s*;'
    r')\s*$'
)


def _nearest_post_line_before(hunk: Hunk, idx: int) -> tuple[int, str] | None:
    """Return the nearest non-blank post-patch line before `idx`.

    Post-patch means context and added lines; deleted lines are ignored because
    they are not present when the marker patch is applied.
    """
    for i in range(idx - 1, -1, -1):
        dl = hunk.body[i]
        if dl.kind not in (" ", "+"):
            continue
        stripped = strip_c_comments([dl.content])[0]
        if _normalize_whitespace(stripped):
            return i, stripped
    return None


def _inside_initializer_open_block(hunk: Hunk, idx: int) -> bool:
    """Return True when `idx` would insert into an initializer block.

    Example:
        static const T values[] =
        {
            marker_here_is_invalid_c;
            VALUE(...),
        };

    A lone `{` is normally a safe statement boundary inside executable code,
    but when the line before it ends in `=`, the brace opens an initializer,
    not a statement block. A statement-form marker there is a syntax error.
    """
    preceding = _nearest_post_line_before(hunk, idx)
    if preceding is None:
        return False
    preceding_idx, preceding_line = preceding
    if _normalize_whitespace(preceding_line) != "{":
        return False
    before_brace = _nearest_post_line_before(hunk, preceding_idx)
    if before_brace is None:
        return False
    return before_brace[1].rstrip().endswith("=")


def _preceding_is_unconditional_transfer(line: str) -> bool:
    """Return True iff `line` (a preceding context line) is a complete
    unconditional control-flow transfer statement (goto, return, break,
    continue, throw, longjmp, abort, exit, __builtin_unreachable).
    A marker placed immediately after such a line is unreachable dead code.

    Strips trailing // and /* */ comments before matching.
    """
    s = re.sub(r'\s*//.*$', '', line)
    s = re.sub(r'\s*/\*.*?\*/\s*$', '', s).rstrip()
    if not s:
        return False
    return bool(_UNCONDITIONAL_TRANSFER_RE.match(s))


def _is_safe_insertion_position(hunk: Hunk, idx: int) -> bool:
    """Composite predicate: True iff all FOUR hardening checks pass for
    body index `idx`.  See plans/2026-06-01-pick-marker-insertion-design.md
    §4 (Checks 1+2+3) and Task 10 regression analysis (Check 4).
    Defense in depth — any single failed check rejects the position.
    """
    # Check 3 — switch no-man's-land
    if _is_switch_no_mans_land(hunk, idx):
        return False
    # Check 6 — a lone `{` after a declaration/assignment ending in `=` opens
    # an initializer block, not an executable block. A statement-form marker
    # immediately inside it is invalid C.
    if _inside_initializer_open_block(hunk, idx):
        return False
    # Check 2 — paren/bracket depth
    if _paren_depth_at(hunk, idx) > 0:
        return False
    # Check 5 — dangling-else guard: a marker is an `if (__dfw_bitmap) ...;`
    # statement.  If the next post-patch line is a BARE `else`/`else if`, that
    # `else` rebinds to the marker's `if` (C binds else to the nearest if).  At
    # runtime, when __dfw_bitmap is set (under the fuzzer) the marker fires and
    # the real else-branch is SKIPPED -> broken control flow / crash.
    # (`} else` is safe: the leading `}` closes the preceding block first.)
    for _i in range(idx, len(hunk.body)):
        _dl = hunk.body[_i]
        if _dl.kind not in (" ", "+"):          # post-patch lines only
            continue
        _following = _normalize_whitespace(strip_c_comments([_dl.content])[0])
        if not _following:
            continue
        _nxt = _following[4:5]
        if _following.startswith("else") and not (_nxt.isalnum() or _nxt == "_"):
            return False
        break
    # Check 1 + Check 4 both need the preceding non-blank line as the C
    # compiler will see it AFTER the patch applies.  That means context
    # (` `) AND added (`+`) lines both count — but deleted (`-`) lines do
    # not, since they disappear in the patched file.
    preceding_idx = None
    for i in range(idx - 1, -1, -1):
        dl = hunk.body[i]
        if dl.kind not in (" ", "+"):
            continue
        stripped = strip_c_comments([dl.content])[0]
        if _normalize_whitespace(stripped):
            preceding_idx = i
            break
    if preceding_idx is None:
        # No preceding line in the hunk window.  Conservative: reject.
        return False
    preceding = strip_c_comments([hunk.body[preceding_idx].content])[0]
    # Check 4 — unconditional control transfer makes the marker unreachable...
    # UNLESS the transfer is the body of a braceless control statement
    # (`if (cond) return X;`, `while (cond) break;`, etc.).  In that case
    # the transfer is CONDITIONAL — execution flows past it when the
    # predicate is false, and the marker IS reachable.
    if _preceding_is_unconditional_transfer(preceding):
        # Look one post-patch line further back for a braceless control
        # opener.  Same kind filter — context + added, not deleted.
        body_before_preceding = None
        for j in range(preceding_idx - 1, -1, -1):
            dl = hunk.body[j]
            if dl.kind not in (" ", "+"):
                continue
            stripped = strip_c_comments([dl.content])[0]
            if _normalize_whitespace(stripped):
                body_before_preceding = stripped
                break
        if body_before_preceding is None or not _line_starts_braceless_block(body_before_preceding):
            return False  # truly unconditional transfer
        # else: braceless-control-body — transfer is conditional, accept
    # Check 1 — preceding-line allowlist
    if not _preceding_ending_is_safe(preceding):
        return False
    return True


def _search_position(hunk: Hunk, first_change: int,
                     backward_zone_start: int = 0) -> int | None:
    """Three-phase search for a safe marker-insertion position.

    Phase 0 (NEW — try first_change directly): if `_is_safe_insertion_position`
    passes at `first_change`, return it immediately.  This preserves the
    OLD picker's tight-gate behavior for the common case where the +/- line
    is already at a clean statement boundary.

    Phase 1 (backward fallback): if Phase 0 rejects first_change, walk from
    `first_change - 1` down to `backward_zone_start`, returning the first
    context-territory index where `_is_safe_insertion_position` passes.

    Phase 2 (forward fallback): if Phase 1 exhausts, walk forward through
    `+`/`-` lines starting AT `first_change + 1`, returning the first index
    where `_is_safe_insertion_position` passes.  Stops at the first context
    line encountered (next edit-run begins) or hunk end.

    Phase 3: return None if all three phases fail.

    Per design §3 plus Task 10 corrections: Phase 0 prevents gratuitous
    backward shifts when the original position was already safe; Phase 1
    handles the W4-class cases where first_change is in syntactically
    unsafe territory.
    """
    # Phase 0: try first_change directly
    if _is_safe_insertion_position(hunk, first_change):
        return first_change
    # Phase 1: backward search through context-territory indices ONLY
    for idx in range(first_change - 1, backward_zone_start - 1, -1):
        if _is_safe_insertion_position(hunk, idx):
            return idx
    # Phase 2: forward search through +/- lines (skip first_change since
    # Phase 0 already covered it).
    for idx in range(first_change + 1, len(hunk.body)):
        dl = hunk.body[idx]
        if dl.kind not in ("+", "-"):
            break
        if _is_safe_insertion_position(hunk, idx):
            return idx
    return None


def find_brace_wrap_body_end(hunk: Hunk, insertion_index: int) -> int | None:
    """Return the body-end index for auto-bracing, or None if not applicable.

    The body is the single statement that follows the (braceless) control
    statement.  We support only single-line bodies (line ends in `;` after
    comment-stripping + whitespace normalization).  The returned
    `body_end_index` is the index of the LAST hunk body line that's part of
    the conditional body; the closing `}` goes after this line.

    Returns None if:
      - insertion_index is out of range
      - The body spans multiple post-patch lines
      - The (single-line) body doesn't end in `;` after normalization

    Caller is responsible for first checking that the preceding context line
    is auto-braceable (`_line_is_auto_braceable`); this helper does not
    re-check.
    """
    if insertion_index >= len(hunk.body):
        return None

    # A change to a single source line shows up in the hunk as either:
    #   - a single '+' or single '-' line (pure addition / pure removal), or
    #   - a '-' immediately followed by a '+' (or rarely '+' then '-')
    #     representing the modification of that one line.
    end = insertion_index
    if insertion_index + 1 < len(hunk.body):
        cur_kind = hunk.body[insertion_index].kind
        nxt_kind = hunk.body[insertion_index + 1].kind
        if (cur_kind, nxt_kind) in (("-", "+"), ("+", "-")):
            end = insertion_index + 1

    # Reconstruct the post-patch view of the body span.  Context (' ') and
    # additions ('+') survive; removals ('-') do not.
    post_lines: list[str] = []
    for idx in range(insertion_index, end + 1):
        dl = hunk.body[idx]
        if dl.kind in (" ", "+"):
            post_lines.append(dl.content)

    if len(post_lines) != 1:
        # Multi-line body — not safe to auto-brace.  Caller should fall back
        # to skipping (with separate telemetry).
        return None

    body_text = strip_c_comments(post_lines)[0]
    body_norm = _normalize_whitespace(body_text)
    if not body_norm.endswith(";"):
        # Body is a single line but isn't a complete statement (e.g., it's
        # just `{`, or it's a label or directive).  Don't risk it.
        return None

    return end


def should_auto_brace_at(hunk: Hunk, insertion_index: int) -> int | None:
    """Return `body_end_index` if the hunk at `insertion_index` needs
    auto-bracing (preceding context is an auto-braceable control statement
    AND the body is a single line ending in `;`).  Returns None otherwise.

    A `None` return here from a caller that already has a non-None
    `insertion_index` from `pick_marker_insertion_index` means: emit a
    normal marker (no brace wrap)."""
    preceding = _find_preceding_context_line(hunk, insertion_index)
    if preceding is None or not _line_is_auto_braceable(preceding):
        return None
    return find_brace_wrap_body_end(hunk, insertion_index)


def should_inject_inside_existing_braces(
    hunk: Hunk, insertion_index: int
) -> int | None:
    """Return the body index of the closing `+}` line if the patch ADDS ITS
    OWN BRACES around a multi-line body that was originally braceless.
    Returns None otherwise.

    This handles the case where the patch wraps a previously-braceless single
    statement in `{ ... }` and adds more statements inside.  Example:

        if (offset < 0)
    -     foo();
    +     {
    +       cleanup();
    +       foo();
    +     }

    The post-patch view is BRACED so the instr.diff is correct as-is.  For
    the markers.diff (which strips `+` lines and converts `-` to context),
    we want the original braceless body to become braced too.  The cleanest
    way to achieve both is to SYNTHESIZE a `+{ ... +}` wrap around the
    entire `+/-` body span: the marker lives inside our synthetic braces,
    AND the patch's own `+{ ... +}` lives nested inside the synthetic
    braces in the instr.diff (functionally equivalent — a nested compound
    statement).

    Return value: the body index of the LAST `+` line in the body span (the
    `+}` line) — this is the `brace_wrap_body_end` the serializer needs to
    emit the closing synthetic `+}`.

    Returns None if:
      - The body's run of consecutive `+`/`-` lines is shorter than 2
        (single-line body — `find_brace_wrap_body_end` handles that already)
      - The first `+` line of the body does NOT start with `{`
      - The last `+` line of the body does NOT end with `}`
    """
    if insertion_index >= len(hunk.body):
        return None

    # Walk the contiguous run of +/- lines starting at insertion_index.  Stop
    # at the first context line (which would end the body span).
    body_indices: list[int] = []
    for idx in range(insertion_index, len(hunk.body)):
        dl = hunk.body[idx]
        if dl.kind in ("+", "-"):
            body_indices.append(idx)
        else:
            break

    if len(body_indices) < 2:
        return None

    # Find the first and last `+` lines in the body span — these are the
    # post-patch view's first and last lines.  The patch's added braces must
    # appear as `+` lines (the user actually typed them).
    plus_indices = [i for i in body_indices if hunk.body[i].kind == "+"]
    if len(plus_indices) < 2:
        return None
    first_plus = plus_indices[0]
    last_plus = plus_indices[-1]

    first_norm = _normalize_whitespace(
        strip_c_comments([hunk.body[first_plus].content])[0]
    )
    last_norm = _normalize_whitespace(
        strip_c_comments([hunk.body[last_plus].content])[0]
    )

    if not first_norm.startswith("{"):
        return None
    if not last_norm.endswith("}"):
        return None

    return last_plus


def _count_braces(stripped_line: str) -> int:
    """Return (open_braces - close_braces) ignoring braces inside string/char
    literals.

    Used by pick_marker_insertion_index to estimate whether the insertion
    point is inside a function body or at file/namespace scope.  Conservative:
    only counts `{` and `}` outside string/char literals; doesn't try to
    handle preprocessor conditionals (`#if 0 ... #endif`).
    """
    # Drop string and char literal contents (keep the quote delimiters so we
    # don't accidentally fuse adjacent code tokens).  strip_c_comments has
    # already removed comments but preserves string contents verbatim, so
    # `{` inside a literal would otherwise be miscounted.
    no_strings = re.sub(r'"(?:\\.|[^"\\])*"', '""', stripped_line)
    no_strings = re.sub(r"'(?:\\.|[^'\\])'", "''", no_strings)
    return no_strings.count("{") - no_strings.count("}")


def _stripped_context_view(hunk: Hunk) -> list[str]:
    """Return `strip_c_comments` applied across the hunk body's content, so
    block-comment state is tracked from line to line.

    Assumes the hunk does not start inside an open `/* ... */` block.  In
    practice hunks begin at meaningful source positions (function bodies,
    declarations) and not mid-block-comment; this assumption keeps the
    helper simple.  A line that is whitespace or pure comment (single-line
    or any portion of a multi-line block) becomes empty after stripping.
    """
    return strip_c_comments([dl.content for dl in hunk.body])


def _post_patch_stripped_view(hunk: Hunk) -> dict[int, str]:
    """Map body index -> comment-stripped content over the POST-PATCH view
    (context + `+` lines, in order), tracking block-comment state ACROSS lines.

    A `+` line that is the interior of a multi-line `/* ... */` comment (e.g.
    ` * foo`) has no comment delimiters of its own, so per-line stripping would
    wrongly treat it as code.  Stripping statefully over the post-patch
    sequence makes such lines strip to empty, so insertion-point selection
    skips them and never lands a marker inside a comment (which would corrupt
    the build: the marker's own `/* PATCH_n */` closes the enclosing comment).

    `-` (removed) lines are not part of the post-patch source and are omitted.
    """
    idxs = [i for i, dl in enumerate(hunk.body) if dl.kind in (" ", "+")]
    stripped = strip_c_comments([hunk.body[i].content for i in idxs])
    return {idxs[k]: stripped[k] for k in range(len(idxs))}


def _view_comment_open_map(hunk: Hunk, kinds: tuple[str, ...]) -> dict[int, bool]:
    """Map body index -> whether a `/* */` block comment is OPEN at the START
    of that line, in the rendering that includes only lines whose kind is in
    `kinds`.  Lines outside `kinds` don't change comment state (they aren't in
    that rendering) but still get an entry — the state a marker inserted there
    would observe.

    Two renderings matter:
      - post-patch view (`.instr.diff`):    kinds = (" ", "+")
      - markers-only view (`.markers.diff`): kinds = (" ", "-")  — here `-`
        lines are emitted as context, so a comment the patch REMOVED is
        resurrected around any marker placed between its lines.

    A marker must not be inserted where EITHER rendering has an open comment,
    or the marker's own `/* PATCH_n */` closes that comment early and corrupts
    the build.  Respects `//` line comments and string/char literals, mirroring
    strip_c_comments.
    """
    out: dict[int, bool] = {}
    in_block = False
    for idx, dl in enumerate(hunk.body):
        out[idx] = in_block
        if dl.kind not in kinds:
            continue
        line = dl.content
        i, n = 0, len(line)
        while i < n:
            ch = line[i]
            nxt = line[i + 1] if i + 1 < n else ""
            if in_block:
                if ch == "*" and nxt == "/":
                    in_block = False
                    i += 2
                else:
                    i += 1
            else:
                if ch == "/" and nxt == "/":
                    break
                if ch == "/" and nxt == "*":
                    in_block = True
                    i += 2
                    continue
                if ch in ('"', "'"):
                    quote = ch
                    i += 1
                    while i < n:
                        c2 = line[i]
                        i += 1
                        if c2 == "\\" and i < n:
                            i += 1
                            continue
                        if c2 == quote:
                            break
                    continue
                i += 1
    return out


def _substantive_stripped_at(hunk: Hunk, idx: int,
                             post_patch: dict[int, str]) -> str:
    """Comment-stripped content of body line `idx` for substantive-change
    detection.  `+` lines use the stateful post-patch view (so multi-line
    comment interiors strip to empty); `-` lines fall back to per-line
    stripping (they aren't in the post-patch source)."""
    if hunk.body[idx].kind == "+":
        return post_patch.get(idx, "")
    return strip_c_comments([hunk.body[idx].content])[0]


def _find_edit_runs(hunk: Hunk) -> list[tuple[int, int]]:
    """Return list of (run_start_idx, run_end_idx_inclusive) for every maximal
    span of +/- lines in `hunk.body`, where context lines that are blank or
    consist entirely of comments do NOT break a run.

    Two runs are separated by at least one SUBSTANTIVE context line — a
    context line that still has non-whitespace content after C-style comment
    stripping.  Pure-whitespace / pure-comment context between edits is
    bridged, because such gaps do not represent executable code between the
    edited regions.  Preprocessor directives (`#if`, `#else`, etc.) ARE
    substantive — they affect compilation — and DO break a run.

    An edit run is the unit at which we place a marker: a hunk that modifies
    non-consecutive executable regions deserves one marker per region so the
    patch-reached signal fires on EACH region's code path.
    """
    stripped = _stripped_context_view(hunk)
    n = len(hunk.body)

    def is_trivial_ctx(idx: int) -> bool:
        return hunk.body[idx].kind == " " and not stripped[idx].strip()

    runs: list[tuple[int, int]] = []
    i = 0
    while i < n:
        if hunk.body[i].kind not in ("+", "-"):
            i += 1
            continue
        run_start = i
        last_edit = i
        i += 1
        while i < n:
            if hunk.body[i].kind in ("+", "-"):
                last_edit = i
                i += 1
                continue
            if is_trivial_ctx(i):
                # Look ahead through trivial context to see if more edits
                # follow.  If yes, bridge the gap; if no, end the run.
                j = i + 1
                while j < n and is_trivial_ctx(j):
                    j += 1
                if j < n and hunk.body[j].kind in ("+", "-"):
                    i = j  # next loop iteration consumes the +/- line
                    continue
                break
            # Substantive context line — end the run here.
            break
        runs.append((run_start, last_edit))
    return runs


def _validate_insertion_index_in_hunk(hunk: Hunk,
                                       first_change: int) -> int | None:
    """Apply file-scope / macro-continuation / braceless / non-statement
    checks to a candidate insertion index.  Returns the index unchanged if
    it's valid, None if the hunk should be skipped at this position.

    Factored out of pick_marker_insertion_index so the same checks can run
    per-edit-run via pick_marker_insertion_indices."""
    # File-scope heuristic (indentation): a +/- line with no leading
    # whitespace is almost certainly at file/namespace scope where inserting
    # a statement-form marker would be a syntax error.
    first_change_content = hunk.body[first_change].content
    if first_change_content and not first_change_content[0].isspace():
        return None

    # Macro-continuation heuristic
    preceding_raw = _find_preceding_context_line_raw(hunk, first_change)
    if preceding_raw is not None and preceding_raw.rstrip().endswith("\\"):
        return None

    preceding = _find_preceding_context_line(hunk, first_change)

    # Non-statement-context heuristic (initializer / argument-list continuation)
    if preceding is not None:
        preceding_rstripped = preceding.rstrip()
        if preceding_rstripped and preceding_rstripped[-1] in (",", "(", "["):
            return None

    # Braceless control flow handling
    if preceding is not None and _line_starts_braceless_block(preceding):
        if (_line_is_auto_braceable(preceding)
                and find_brace_wrap_body_end(hunk, first_change) is not None):
            return first_change
        if should_inject_inside_existing_braces(hunk, first_change) is not None:
            return first_change
        return None

    return first_change


# Matches a bare `else` / `else if (...)` branch header (optionally with a
# trailing `{`).  Used by the per-view branch placement to put a marker INSIDE
# the patched else-branch (so it fires iff that branch runs) — instead of
# letting the dangling-else guard push it backward into the sibling branch.
# Deliberately does NOT match `} else` (the leading `}` means it isn't a
# dangling slot) or same-line bodies like `else foo();` (nothing is allowed
# after the header/`)` except an optional `{`).
_ELSE_BRANCH_HEADER_RE = re.compile(r"^else(\s+if\s*\(.*\))?\s*\{?$")


@dataclass
class PlacedMarker:
    """One logical marker with its (possibly per-view-distinct) insertion.

    `.instr.diff` and `.markers.diff` are rendered from the SAME hunk but
    different renderings — post-patch (` `+`+`) vs markers-only (` `+`-`).
    When a marker lives inside a branch whose header was MODIFIED by the patch
    (e.g. `-else if (*s)` / `+else if (ch)`), the vuln body and patched body
    live at different body indices, so each view needs its own
    `(inject_at, brace_wrap_body_end)`.  Both views share one `marker_index`
    (assigned by the generator) so the offset/PATCH_n matches.  For the common
    case the two views coincide.
    """
    instr_inject_at: int
    instr_brace_end: int | None
    markers_inject_at: int
    markers_brace_end: int | None


def _view_branch_placement(
    hunk: Hunk, run_start: int, run_end: int,
    view_kinds: tuple[str, ...], comment_open: dict[int, bool],
) -> tuple[int, int | None] | None:
    """Within `view_kinds` (the lines visible in one rendering), find an
    `else`/`else if` branch header at the start of the run and return
    `(inject_at, brace_end)` for a marker placed as the FIRST statement of
    that branch's body.  `brace_end` is None when the branch is already braced
    (`else {`); otherwise it is the body index so the serializer wraps the
    braceless single-statement body in `{ marker; body; }`.

    Returns None when there is no such header/body in this view, or the body
    is not a single statement we can safely instrument (caller falls back).
    """
    hdr_idx = None
    for i in range(run_start, run_end + 1):
        if hunk.body[i].kind not in view_kinds:
            continue
        s = _normalize_whitespace(strip_c_comments([hunk.body[i].content])[0])
        if _ELSE_BRANCH_HEADER_RE.match(s):
            hdr_idx = i
            break
    if hdr_idx is None:
        return None
    hdr_s = _normalize_whitespace(strip_c_comments([hunk.body[hdr_idx].content])[0])
    braced = hdr_s.endswith("{")
    # First substantive (non-blank, non-comment) body line after the header in
    # this view.  May fall outside the run (e.g. a shared context body line).
    body_idx = None
    for i in range(hdr_idx + 1, len(hunk.body)):
        if hunk.body[i].kind not in view_kinds:
            continue
        if comment_open.get(i):
            continue
        s = _normalize_whitespace(strip_c_comments([hunk.body[i].content])[0])
        if not s:
            continue
        body_idx = i
        break
    if body_idx is None:
        return None
    body_s = _normalize_whitespace(strip_c_comments([hunk.body[body_idx].content])[0])
    # `{` on its OWN line: header is `else`/`else if (...)`, brace on the next
    # line.  Treat as braced and step past the `{` to the first real statement.
    if not braced and body_s == "{":
        braced = True
        nxt = None
        for i in range(body_idx + 1, len(hunk.body)):
            if hunk.body[i].kind not in view_kinds:
                continue
            if comment_open.get(i):
                continue
            s = _normalize_whitespace(strip_c_comments([hunk.body[i].content])[0])
            if not s:
                continue
            nxt = i
            body_s = s
            break
        if nxt is None:
            return None
        body_idx = nxt
    if braced:
        # Marker goes right after the existing `{`; the body may be ANY
        # statement (including a nested control header) — placement as the
        # first statement of an already-braced block is always safe.
        return (body_idx, None)
    # Braceless branch: wrap the single-statement body in `{ marker; body; }`.
    # The body must be a lone statement ending in `;` (not a block opener or
    # another braceless control we'd have to brace recursively).
    if body_s == "{" or _line_starts_braceless_block(body_s):
        return None
    if not body_s.endswith(";"):
        return None
    return (body_idx, body_idx)


def _else_branch_perview(
    hunk: Hunk, run_start: int, run_end: int,
    post_open: dict[int, bool], markers_open: dict[int, bool],
) -> tuple[tuple[int, int | None] | None, tuple[int, int | None] | None]:
    """Per-view branch placement for a run that instruments an `else`/`else if`
    branch.  Returns `(instr_placement, markers_placement)`, each an
    `(inject_at, brace_end)` or None.  Either side may be None when that
    rendering has no matching branch body — a purely-added branch (no vuln
    counterpart), a purely-removed branch, or a reindentation that split the
    vuln (`-`) and patched (`+`) branches into separate single-sided runs.
    The caller fills a None side with the shared three-phase position so the
    side that DOES have the branch is still placed branch-precise.

    Returns `(None, None)` when the run does not START with an else-header
    (gate): without this, a large reindentation/refactor run that merely
    CONTAINS an else deeper inside would tunnel the marker into that incidental
    branch (burying a region-entry signal in a rare sub-path).
    """
    first_change = None
    for i in range(run_start, run_end + 1):
        if hunk.body[i].kind not in ("+", "-"):
            continue
        if post_open.get(i) or markers_open.get(i):
            continue
        s = _normalize_whitespace(strip_c_comments([hunk.body[i].content])[0])
        if s:
            first_change = i
            break
    if first_change is None:
        return (None, None)
    fc_s = _normalize_whitespace(strip_c_comments([hunk.body[first_change].content])[0])
    if not _ELSE_BRANCH_HEADER_RE.match(fc_s):
        return (None, None)
    instr = _view_branch_placement(hunk, run_start, run_end, (" ", "+"), post_open)
    markers = _view_branch_placement(hunk, run_start, run_end, (" ", "-"), markers_open)
    return (instr, markers)


# Matches a struct/union/enum/typedef aggregate close: `} Identifier ... ;`
# (close-brace, then a tag/typedef-name identifier, then eventually `;`).  A
# function or control block closes with a bare `}` (or `} else` / `} while
# (...)`), never `} Name;`, so this signature reliably marks aggregate scope.
_AGGREGATE_CLOSE_RE = re.compile(r"^\}\s*[A-Za-z_]\w*[\w\s\*,\[\]\(\)]*;")


def _inside_aggregate_definition(hunk: "Hunk", first_change: int) -> bool:
    """True if the insertion point at `first_change` is inside a struct/union/
    enum/typedef *type definition* (rather than a function body).

    The column-0 file-scope guard misses this case because aggregate members
    are indented exactly like function-body statements.  We disambiguate by
    scanning FORWARD to the first brace: an aggregate definition closes with
    `} Identifier;` (its tag / typedef name), whereas executable scope either
    opens a block (`{`) or closes with a bare `}` / `} else` / `} while (...)`.
    Inserting a statement-form marker at aggregate scope is a syntax error, so
    callers skip the run when this returns True.

    Conservative by construction: it returns True only when it positively
    identifies an aggregate close as the first brace, so it can never relocate
    a placement that the picker was already making safely — at worst it misses
    a struct case whose close brace is outside the hunk window (status quo).
    """
    for idx in range(first_change, len(hunk.body)):
        dl = hunk.body[idx]
        if dl.kind not in (" ", "+", "-"):
            continue
        s = strip_c_comments([dl.content])[0].strip()
        if not s:
            continue
        # First block-opener -> entering/inside executable scope: safe.
        if "{" in s:
            return False
        if s.startswith("}"):
            rest = s[1:].lstrip()
            # `} else`, `} while (...)`, `} catch` -> control-block close: safe.
            if re.match(r"(else|while|catch)\b", rest):
                return False
            # `} Identifier ... ;` -> aggregate/typedef close: NOT safe.
            return bool(_AGGREGATE_CLOSE_RE.match(s))
        # A non-brace, non-blank line that isn't a close keeps the scan going
        # (struct members are plain declarations).  We only conclude once a
        # brace is reached, so reaching end-of-hunk returns the safe default.
    return False


def _plan_run_shared(
    hunk: Hunk, run_start: int, run_end: int, prev_run_end: int,
    post_patch: dict[int, str], post_open: dict[int, bool],
    markers_open: dict[int, bool],
) -> int | None:
    """Shared (single-position) marker index for one edit-run — the original
    three-phase behavior, factored out so both `pick_marker_insertion_indices`
    and `plan_marker_placements` use one implementation.  Returns the body
    index, or None to drop the run.
    """
    # Find first substantive +/- line in this run.
    first_change: int | None = None
    for idx in range(run_start, run_end + 1):
        if hunk.body[idx].kind not in ("+", "-"):
            continue
        if post_open[idx] or markers_open[idx]:
            continue
        stripped = _substantive_stripped_at(hunk, idx, post_patch)
        if _normalize_whitespace(stripped):
            first_change = idx
            break
    if first_change is None:
        return None

    # File-scope guard.
    first_change_content = hunk.body[first_change].content
    if first_change_content and not first_change_content[0].isspace():
        return None

    # Aggregate-scope guard: indented members of a struct/union/enum/typedef
    # definition look like indented function-body statements to the column-0
    # file-scope guard above; a statement-form marker there is a syntax error.
    if _inside_aggregate_definition(hunk, first_change):
        return None

    # Macro-continuation guard.
    preceding_raw = _find_preceding_context_line_raw(hunk, first_change)
    if preceding_raw is not None and preceding_raw.rstrip().endswith("\\"):
        return None

    # Braceless control flow guard.
    preceding = _find_preceding_context_line(hunk, first_change)
    if preceding is not None and _line_starts_braceless_block(preceding):
        if (_line_is_auto_braceable(preceding)
                and find_brace_wrap_body_end(hunk, first_change) is not None):
            return first_change
        if should_inject_inside_existing_braces(hunk, first_change) is not None:
            return first_change
        return None

    # Three-phase search bounded to this run's backward zone.  Mirrors
    # _search_position but additionally skips any index where EITHER comment-
    # open map flags an open block comment.
    backward_zone_start = prev_run_end + 1
    # Phase 0: try first_change directly (with comment-state guard).
    if not (post_open[first_change] or markers_open[first_change]):
        if _is_safe_insertion_position(hunk, first_change):
            return first_change
    # Phase 1: backward search through context-territory.
    for bi in range(first_change - 1, backward_zone_start - 1, -1):
        if post_open[bi] or markers_open[bi]:
            continue
        if _is_safe_insertion_position(hunk, bi):
            return bi
    # Phase 2: forward search through +/- lines.
    for bi in range(first_change + 1, len(hunk.body)):
        dl = hunk.body[bi]
        if dl.kind not in ("+", "-"):
            break
        if post_open[bi] or markers_open[bi]:
            continue
        if _is_safe_insertion_position(hunk, bi):
            return bi
    return None


def pick_marker_insertion_indices(hunk: Hunk) -> list[int]:
    """Return one valid insertion index PER edit-run in the hunk (shared view).

    Thin wrapper over `_plan_run_shared`, retained for callers that only need
    the instr-side index (e.g. tests).  `plan_marker_placements` is the richer
    entry point the generator uses.
    """
    post_patch = _post_patch_stripped_view(hunk)
    post_open = _view_comment_open_map(hunk, (" ", "+"))
    markers_open = _view_comment_open_map(hunk, (" ", "-"))
    results: list[int] = []
    prev_run_end: int = -1
    for run_start, run_end in _find_edit_runs(hunk):
        idx = _plan_run_shared(hunk, run_start, run_end, prev_run_end,
                               post_patch, post_open, markers_open)
        if idx is not None:
            results.append(idx)
        prev_run_end = run_end
    return results


def plan_marker_placements(hunk: Hunk) -> list[PlacedMarker]:
    """Return per-view marker placements, one per instrumentable edit-run.

    For each run, first tries branch-precise per-view placement
    (`_else_branch_perview`); if that doesn't apply, falls back to the shared
    three-phase position and computes its brace wrap exactly as the generator
    historically did (`should_inject_inside_existing_braces` then
    `should_auto_brace_at`).
    """
    post_patch = _post_patch_stripped_view(hunk)
    post_open = _view_comment_open_map(hunk, (" ", "+"))
    markers_open = _view_comment_open_map(hunk, (" ", "-"))
    out: list[PlacedMarker] = []
    prev_run_end: int = -1

    def _shared_placement():
        idx = _plan_run_shared(hunk, run_start, run_end, prev_run_end,
                               post_patch, post_open, markers_open)
        if idx is None:
            return None
        be = should_inject_inside_existing_braces(hunk, idx)
        if be is None:
            be = should_auto_brace_at(hunk, idx)
        return (idx, be)

    for run_start, run_end in _find_edit_runs(hunk):
        instr_pl, markers_pl = _else_branch_perview(
            hunk, run_start, run_end, post_open, markers_open)
        if instr_pl is None and markers_pl is None:
            # Not an else-branch run (or gate failed) -> shared three-phase.
            shared = _shared_placement()
            if shared is not None:
                out.append(PlacedMarker(shared[0], shared[1], shared[0], shared[1]))
            prev_run_end = run_end
            continue
        # At least one view is branch-precise; fill a missing side with the
        # shared three-phase position (best effort for the side lacking the
        # branch — e.g. a purely-added branch's vuln side).
        shared = _shared_placement() if (instr_pl is None or markers_pl is None) else None
        if (instr_pl is None or markers_pl is None) and shared is None:
            # One view is branch-precise but the OTHER can't be placed at all
            # (no branch in that view AND no safe shared slot).  Never cross-use
            # the other view's index — it would land the marker on a removed/
            # foreign line and corrupt that rendering.  Drop the marker for this
            # run entirely (keeps instr/markers offset symmetry intact).
            prev_run_end = run_end
            continue
        if instr_pl is None:
            instr_pl = shared
        if markers_pl is None:
            markers_pl = shared
        out.append(PlacedMarker(instr_pl[0], instr_pl[1], markers_pl[0], markers_pl[1]))
        prev_run_end = run_end
    return out


def pick_marker_insertion_index(hunk: Hunk) -> int | None:
    """Return the body index where the marker line should be inserted, or
    None if the hunk should be skipped.

    Uses the three-phase search in `_search_position`: backward through
    context lines (default — avoids false-negative gate misses), then
    forward through +/- lines (fallback), then None.  Each candidate is
    validated by `_is_safe_insertion_position` (Checks 1+2+3 in design §4).

    Pre-search file-scope guard: a `+`/`-` line at column 0 is almost
    certainly at file/namespace scope (e.g. `#include`, top-level
    `namespace ns {`) where inserting a statement-form marker is a syntax
    error.  Skip such hunks outright — no point searching context lines
    upward either, since the surrounding scope is wrong.

    For the braceless-but-auto-braceable case (`if`/`for`/`while` + single-
    line body ending in `;`), this function still returns the insertion
    index and the caller MUST call `should_auto_brace_at` to learn whether
    to wrap the body in `{ ... }` and where to put the closing brace.
    """
    # Find the first substantive +/- line (skip blank or pure-comment context).
    post_patch = _post_patch_stripped_view(hunk)
    post_open = _view_comment_open_map(hunk, (" ", "+"))
    markers_open = _view_comment_open_map(hunk, (" ", "-"))
    first_change: int | None = None
    for idx, dl in enumerate(hunk.body):
        if dl.kind in ("+", "-"):
            if post_open[idx] or markers_open[idx]:
                continue
            stripped = _substantive_stripped_at(hunk, idx, post_patch)
            if _normalize_whitespace(stripped):
                first_change = idx
                break

    if first_change is None:
        return None

    # File-scope heuristic (unchanged): a +/- line with no leading whitespace
    # is almost certainly file/namespace scope.  Skip without searching.
    first_change_content = hunk.body[first_change].content
    if first_change_content and not first_change_content[0].isspace():
        return None

    # Aggregate-scope guard (see _inside_aggregate_definition): struct/union/
    # enum/typedef members are indented, so the column-0 guard above misses them.
    if _inside_aggregate_definition(hunk, first_change):
        return None

    # Macro-continuation heuristic (unchanged): preceding raw context line
    # ending in `\` means we're inside a multi-line macro definition.
    preceding_raw = _find_preceding_context_line_raw(hunk, first_change)
    if preceding_raw is not None and preceding_raw.rstrip().endswith("\\"):
        return None

    # Braceless control flow (unchanged): preceding line is a braceless
    # if/for/while/else/do.  Auto-brace logic in the generator may handle
    # if/for/while but not else/do.
    preceding = _find_preceding_context_line(hunk, first_change)
    if preceding is not None and _line_starts_braceless_block(preceding):
        if (_line_is_auto_braceable(preceding)
                and find_brace_wrap_body_end(hunk, first_change) is not None):
            return first_change
        if should_inject_inside_existing_braces(hunk, first_change) is not None:
            return first_change
        return None

    # Three-phase search using the new shared helper.
    return _search_position(hunk, first_change, backward_zone_start=0)


def classify_skip_reason(hunk: Hunk) -> str:
    """For a hunk where pick_marker_insertion_index returned None, return a
    short label describing WHY it was skipped.

    Returns one of:
      - "file_scope"            — +/- line at column 0 OR preceding context
                                  is an expression/initializer continuation
      - "aggregate_scope"       — insertion point is inside a struct/union/
                                  enum/typedef type definition (indented
                                  members defeat the column-0 file_scope guard;
                                  detected by an aggregate close `} Name;`)
      - "macro_continuation"    — preceding context line ends with `\\`,
                                  i.e. we're inside a `\\`-continued
                                  multi-line `#define` macro definition
                                  where inserting a marker (with no `\\`
                                  of its own) would terminate the macro
                                  early
      - "braceless"             — preceding context is a braceless control
                                  statement we don't know how to safely
                                  auto-brace (`else`, `else if`, `do`)
      - "braceless_multiline"   — preceding context IS an auto-braceable
                                  `if`/`for`/`while` but the body spans
                                  multiple lines or doesn't end in `;`
      - "no_change"             — no substantive +/- line was found
      - "switch_nomansland"     — Check 3: candidate is in the dead-code zone
                                  between a `switch` opening `{` and the first
                                  `case`/`default` label
      - "paren_depth"           — Check 2: unclosed `(` or `[` at the candidate
                                  position
      - "preceding_unsafe"      — Check 1: preceding-line ending is not in the
                                  allowlist (e.g. ends with an operator or comma
                                  that doesn't trigger "file_scope")
      - "other"                 — should not happen given current logic;
                                  defensive default
    """
    first_change: int | None = None
    for idx, dl in enumerate(hunk.body):
        if dl.kind in ("+", "-"):
            stripped = strip_c_comments([dl.content])[0]
            if _normalize_whitespace(stripped):
                first_change = idx
                break
    if first_change is None:
        return "no_change"

    first_change_content = hunk.body[first_change].content
    if first_change_content and not first_change_content[0].isspace():
        return "file_scope"

    if _inside_aggregate_definition(hunk, first_change):
        return "aggregate_scope"

    # Macro-continuation check matches the same predicate used by
    # pick_marker_insertion_index — must come BEFORE the braceless checks
    # because a `\`-continued `{` line above the insertion point would
    # otherwise be misclassified as the start of a braceless control body.
    preceding_raw = _find_preceding_context_line_raw(hunk, first_change)
    if preceding_raw is not None and preceding_raw.rstrip().endswith("\\"):
        return "macro_continuation"

    preceding = _find_preceding_context_line(hunk, first_change)

    if preceding is not None:
        preceding_rstripped = preceding.rstrip()
        if preceding_rstripped and preceding_rstripped[-1] in (",", "(", "["):
            return "file_scope"

    if preceding is not None and _line_starts_braceless_block(preceding):
        if _line_is_auto_braceable(preceding):
            # Auto-braceable control statement, but pick_marker_insertion_index
            # still returned None — that can only mean the body was multi-line
            # or didn't terminate in `;`.
            return "braceless_multiline"
        return "braceless"

    # Existing checks already returned for file_scope, macro_continuation,
    # braceless, braceless_multiline, no_change.  If we got here, the
    # candidate position failed because of one of the new Check 2/3 paths or
    # the tightened Check 1 ending allowlist.
    #
    # Check 3 first (most specific): switch no-man's-land
    if _is_switch_no_mans_land(hunk, first_change):
        return "switch_nomansland"
    # Check 2: paren/bracket depth at the candidate
    if _paren_depth_at(hunk, first_change) > 0:
        return "paren_depth"
    # Check 1: preceding-line ending is not in the allowlist
    if preceding is not None and not _preceding_ending_is_safe(preceding):
        return "preceding_unsafe"
    return "other"


# Matches the marker line emitted by the generator.  Used by count_markers
# (count) and offset_marker_indices (textual rewrite for compound builds).
_MARKER_LINE_RE = re.compile(
    r"(__dfw_bitmap\[)(\d+)(\] = 1; /\* PATCH_)(\d+)(\s*\*/)"
)


def count_markers(diff_text: str) -> int:
    """Count `__dfw_bitmap[N] = 1; /* PATCH_M */` marker lines in a diff."""
    return len(_MARKER_LINE_RE.findall(diff_text))


def offset_marker_indices(diff_text: str, offset: int) -> str:
    """Subtract `offset` from each bitmap byte position and add `offset` to
    each PATCH_<i> label.  Used by build_harness when applying a second
    patch's markers in a compound build.

    Each marker line `__dfw_bitmap[N] = 1; /* PATCH_M */` becomes
    `__dfw_bitmap[N - offset] = 1; /* PATCH_M + offset */`.
    """
    if offset == 0:
        return diff_text

    def _sub(m: re.Match) -> str:
        prefix, byte_str, mid, label_str, suffix = m.groups()
        new_byte = int(byte_str) - offset
        new_label = int(label_str) + offset
        return f"{prefix}{new_byte}{mid}{new_label}{suffix}"

    return _MARKER_LINE_RE.sub(_sub, diff_text)


def adjust_marker_offsets_for_map_size(diff_text: str, variant_map_size: int) -> str:
    """Rewrite every marker line's bitmap byte position so it matches the
    variant's map_size.  The marker's `PATCH_M` label carries the marker
    index M (unchanged by this function); the byte position becomes
    `variant_map_size - 1 - M`.

    Generator emits patches with canonical byte positions assuming
    map_size=65536, but each variant of a CVE may have a different map_size
    (e.g. libredwg-2021-42586 has vuln_vs_dev=65536 but vuln_vs_agentic-5.2=
    262144).  Build_harness MUST call this on every patch before applying
    so the marker writes hit the same bytes the fuzzer's executor reads.

    Composes cleanly with offset_marker_indices for compound builds: do
    offset_marker_indices first (to bump the marker indices for secondary
    patches), then this function (to set the byte position from the bumped
    indices and variant's map_size).
    """
    def _sub(m: re.Match) -> str:
        prefix, _old_byte, mid, label_str, suffix = m.groups()
        new_byte = variant_map_size - 1 - int(label_str)
        return f"{prefix}{new_byte}{mid}{label_str}{suffix}"

    return _MARKER_LINE_RE.sub(_sub, diff_text)

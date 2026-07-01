#!/usr/bin/env python3
"""Gate stdout-capture configs onto the fork+exec executor.

Per-iteration stdout capture under the AFL persistent forkserver has a
confirmed one-read timing race: the inherited pipe has no per-child EOF, so the
child's output lands tens of milliseconds after the status word. The fork+exec
`DiffProcessExecutor` captures correctly via per-child EOF. So any config that
needs stdout capture must run on fork+exec — i.e. set
`[target] forkserver = false`. Coverage bitmap + file/dir output comparison are
proven safe under the forkserver, so NON-capture configs are left untouched and
keep the forkserver speedup.

"needs capture" mirrors the Rust `needs_stdout_capture` in
harness/fuzzer/src/config.rs:
  - stdout: output.compare_stdout == true, OR a divergence-rule predicate whose
    target is v1_stdout/v2_stdout

(stderr-content divergence was retired; the v1_stderr/v2_stderr predicate
targets no longer exist, so capture detection is stdout-only.)

Idempotent: re-running on an already-gated file is a no-op. The 8 setup_args
configs already carry `forkserver = false`; they overlap harmlessly here.

Usage: python3 configs/gate_capture_forkserver.py [--apply] configs/
"""
import re
import sys
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on older interpreters only
    import tomli as tomllib


def wants_stdout(rt: dict) -> bool:
    """True iff the runtime_config needs stdout capture (mirrors Rust)."""
    if rt.get("output", {}).get("compare_stdout", False):
        return True
    for rule in rt.get("divergence", {}).get("rules", []):
        for p in rule.get("predicates", []):
            if p.get("target") in ("v1_stdout", "v2_stdout"):
                return True
    return False


def needs_capture(rt: dict) -> bool:
    # stderr-content divergence retired: capture detection is stdout-only.
    return wants_stdout(rt)


def upsert_forkserver_false(text: str) -> str:
    """Ensure `[target] forkserver = false` is present (idempotent).

    In-place rewrite arm: matches a `forkserver = ...` key in ANY section, not
    just [target].  Acceptable here because forkserver is only ever set under
    [target] in these configs.  Otherwise insert the line immediately after the
    [target] header.  No-op (returns input unchanged) when there is no [target]
    header to anchor on.
    """
    if re.search(r"^\s*forkserver\s*=", text, re.MULTILINE):
        return re.sub(r"^\s*forkserver\s*=.*$", "forkserver = false",
                      text, flags=re.MULTILINE)
    m = re.search(r"^\[target\]\s*$", text, re.MULTILINE)
    if m is None:
        return text
    insert_at = m.end()
    # Skip the newline that ends the header line so we insert on the next line.
    if insert_at < len(text) and text[insert_at] == "\n":
        insert_at += 1
    return text[:insert_at] + "forkserver = false\n" + text[insert_at:]


def main():
    apply = "--apply" in sys.argv
    args = [a for a in sys.argv[1:] if a != "--apply"]
    root = Path(args[0]) if args else Path("configs")
    n_changed = 0
    for rt_path in root.rglob("runtime_config.toml"):
        bt_path = rt_path.with_name("build_config.toml")
        if not bt_path.exists():
            continue
        rt = tomllib.loads(rt_path.read_text(encoding="utf-8"))
        if not needs_capture(rt):
            continue
        rt_text = rt_path.read_text(encoding="utf-8")
        new_rt = upsert_forkserver_false(rt_text)
        if new_rt != rt_text:
            n_changed += 1
            if apply:
                rt_path.write_text(new_rt, encoding="utf-8")
    verb = "set" if apply else "would set"
    print(f"{verb} forkserver=false in {n_changed} capture runtime_configs")


if __name__ == "__main__":
    main()

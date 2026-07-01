#!/usr/bin/env python3
"""Ground-truth lookups + PoC-behavior validation for generated variant configs.

Pure functions (no Docker):
  - cve_dir_to_key(path) -> "<proj>.cve-<id>"
  - patch_resolves_crash(cve_key, patch_model) -> bool | None
  - dev_validated(cve_key) -> bool

PoC-behavior check (shells out to an already-set-up container):
  - check_poc_behavior(container, host_runtime_cfg, poc_in_ctr)
    seeds ONLY the PoC, wipes the findings dir so the fuzzer can't resume from
    a stale corpus, runs a short DFW_DEBUG pass, and reads the FIRST exec whose
    input_len matches the PoC size — that is the seed's calibration exec (the
    raw PoC, before any mutation/trim). From it we get per-version crash signal
    AND marker firing (patch-reached) AND gate state. Markers only populate the
    fuzzer's shmem bitmap, so a bare `docker exec` of the binary can't observe
    them — the fuzzer must run the input. Clearing findings first is essential:
    otherwise the run resumes from a prior corpus and never re-executes the raw
    PoC.
"""
import json, re, shlex, subprocess, sys, tomllib
from pathlib import Path

VAL = Path(__file__).resolve().parents[1] / "patch_analysis" / "validation"
# CONFIRM #2: treat verdict=="ERROR" as not-validated (skip) when True.
DEV_SKIP_ON_ERROR = True
_VAL_FILE = {
    "agentic-5-mini": "agenticrepair_gpt-5-mini_05_20.json",
    "agentic-5.2":    "agenticrepair_gpt-5.2_05_20.json",
    "smola-5-mini":   "smola_gpt-5-mini_05_20.json",
    "smola-5.2":      "smola_gpt-5.2_05_20.json",
}
_cache: dict[str, dict] = {}

def _load(name: str) -> dict:
    if name not in _cache:
        _cache[name] = json.loads((VAL / name).read_text())
    return _cache[name]

def cve_dir_to_key(cve_dir: Path) -> str:
    # configs/njs/njs-2022-32414 -> njs.cve-2022-32414
    proj = cve_dir.parent.name
    cve_id = cve_dir.name[len(proj) + 1:]  # strip "njs-"
    return f"{proj}.cve-{cve_id}"

def patch_resolves_crash(cve_key: str, patch_model: str):
    """True/False if the agentic/smola patch resolves the crash; secbench/dev
    are always-resolve by policy; None if unknown."""
    if patch_model == "secbench":
        return True
    if patch_model == "dev":
        return dev_validated(cve_key)
    f = _VAL_FILE.get(patch_model)
    if not f:
        return None
    entry = _load(f).get(cve_key)
    if not entry:
        return None
    return entry.get("validate_patch") == "success"

def dev_validated(cve_key: str) -> bool:
    entry = _load("dev_validation_04_21.json").get(cve_key)
    if not entry:
        return False
    if entry.get("verdict") == "PASS":
        return True
    if entry.get("verdict") == "ERROR" and not DEV_SKIP_ON_ERROR:
        return True   # CONFIRM #2 alternative: proceed on ERROR
    return False

def check_poc_behavior(container: str, host_runtime_cfg: str, poc: str,
                       in_ctr_runtime_cfg: str = "/testcase/libafl-runtime_config.toml") -> dict:
    """Run the fuzzer once on the PoC-only seed (fresh corpus) and parse the
    seed's calibration exec. host_runtime_cfg is the host-side config (parsed
    for output/seeds dirs + file_extension); poc is the PoC path in-container.
    Returns per-version crash signal, marker firing (patch-reached), and gate."""
    cfg = tomllib.loads(Path(host_runtime_cfg).read_text())
    corpus = cfg["corpus"]
    output_dir = corpus["output_dir"]
    seeds_dir = corpus["seeds_dir"]
    ext = corpus["file_extension"]
    size = subprocess.run(["docker", "exec", container, "stat", "-c", "%s", poc],
                          capture_output=True, text=True).stdout.strip()
    if not size.isdigit():
        # Without a concrete byte size the `input_len={size} ` grep degrades to
        # `input_len= ` and would match an arbitrary exec line — bail instead.
        return {"error": f"could not stat PoC {poc} (size={size!r})", "raw": "",
                "v1_sig": None, "v2_sig": None, "v1_marker": None,
                "v2_marker": None, "gate_v1": None, "gate_v2": None}
    cmd = (
        f"rm -rf {shlex.quote(output_dir)} {shlex.quote(seeds_dir)} && "
        f"mkdir -p {shlex.quote(seeds_dir)} && "
        f"cp {shlex.quote(poc)} {shlex.quote(seeds_dir)}/seed.{ext} && "
        f"sed 's/^max_seconds.*/max_seconds = 5/' {shlex.quote(in_ctr_runtime_cfg)} > /tmp/dfw-poc.toml && "
        f"cd /testcase && DFW_DEBUG=1 timeout 40 ./libafl-fuzzer /tmp/dfw-poc.toml 2>&1 | "
        f"grep -m1 'input_len={size} '"
    )
    out = subprocess.run(["docker", "exec", container, "bash", "-c", cmd],
                         capture_output=True, text=True, timeout=90).stdout
    def sig(v):
        m = re.search(rf"{v}\[exit=\S+ sig=(true|false)", out)
        return (m.group(1) == "true") if m else None
    def marker(v):
        m = re.search(rf"{v}\[[^\]]*markers=\[([^\]]*)\]", out)
        return any(x.strip() not in ("", "0") for x in m.group(1).split(",")) if m else None
    def gate(g):
        m = re.search(rf"{g}=(true|false)", out)
        return (m.group(1) == "true") if m else None
    return {"raw": out.strip(), "poc_size": size,
            "v1_sig": sig("v1"), "v2_sig": sig("v2"),
            "v1_marker": marker("v1"), "v2_marker": marker("v2"),
            "gate_v1": gate("gate_v1"), "gate_v2": gate("gate_v2")}

if __name__ == "__main__":
    # quick CLI: smoke_validate.py <cve_dir> <patch_model>  -> prints expectation
    cve_dir = Path(sys.argv[1]); model = sys.argv[2]
    key = cve_dir_to_key(cve_dir)
    print(json.dumps({"cve_key": key, "patch_model": model,
                      "patch_resolves_crash": patch_resolves_crash(key, model),
                      "dev_validated": dev_validated(key)}))

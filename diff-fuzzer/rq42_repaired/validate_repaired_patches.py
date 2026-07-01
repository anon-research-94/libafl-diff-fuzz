#!/usr/bin/env python
"""Clean-patch PoC validation for the RQ4.2 repaired patches.

For each (CVE, arm): start a fresh secb container, `git clean` + `git apply` the
(source-filtered, NON-instrumented) patch, run `secb build` then `secb repro`, and
classify the repair as:

    VALID             - applies, builds, and the PoC no longer crashes
    APPLY_FAIL        - patch does not apply
    BUILD_FAIL        - applies but does not compile
    POC_NOT_RESOLVED  - applies + builds but the PoC still crashes
    ERROR             - container/docker failure

Writes validation_report.{md,jsonl} and subset_rq42_repaired_valid.txt (CVEs whose
BOTH arms are VALID), so the smoke/campaign scripts only ever fuzz repairs that
genuinely build and fix the bug. Each container is always removed (finally).

Reuses the proven apply->build->repro helpers from
diff-fuzzer/patch_analysis/apply_patches.py (apply_patch_in_container,
run_poc_container). Containers are created here with unique per-(cve,arm) names so
arms can validate in parallel (apply_patches.start_docker_instance hardcodes a
per-CVE name, which would collide across the two arms). Runs on the Docker machine.
"""
import argparse, concurrent.futures, json, re, sys, traceback
from pathlib import Path

import docker

# Reuse apply_patches.py's container apply + PoC helpers.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "patch_analysis"))
import apply_patches as ap   # noqa: E402

ARMS = [("rq4-oh-5.2-fuzz", "vuln_vs_rq4-oh-5.2-fuzz"),
        ("rq4-oh-5.2-nofuzz", "vuln_vs_rq4-oh-5.2-nofuzz")]


def _src_dir(build_cfg: Path) -> str:
    m = re.search(r'^\s*src_dir\s*=\s*"([^"]+)"', build_cfg.read_text(), re.M)
    return m.group(1) if m else ""


def validate_one(proj: str, cve: str, token: str, variant: str, cve_dir: Path,
                 build_timeout: int, repro_timeout: int) -> dict:
    rec = {"proj": proj, "cve": cve, "token": token, "variant": variant,
           "status": "ERROR", "stage": "", "detail": ""}
    work_dir = _src_dir(cve_dir / variant / "build_config.toml")
    patch = cve_dir / f"{token}.diff"
    if not patch.is_file() or not work_dir:
        rec["detail"] = f"missing patch or src_dir ({patch}, {work_dir!r})"
        return rec
    instance = {"instance_id": f"{proj}.cve-{cve}", "project_name": proj, "work_dir": work_dir}
    img = f"hwiwonlee/secb.eval.x86_64.{proj}.cve-{cve}:patch"
    ctr_name = "valrq42-" + re.sub(r"[^a-z0-9]", "", f"{proj}{cve}{token}".lower())[:50]

    client = docker.from_env()   # per-call: docker-py sessions are not thread-safe
    for stale in client.containers.list(all=True, filters={"name": ctr_name}):
        stale.remove(force=True)
    try:
        container = client.containers.run(
            img, "bash", name=ctr_name, detach=True, tty=True,
            working_dir=work_dir, network_mode="host", platform="linux/amd64")
    except Exception as e:
        rec.update(stage="run", detail=str(e)[-500:])
        return rec
    try:
        _ec, out = container.exec_run("printenv SANITIZER")
        instance["sanitizer"] = (out.decode().strip() or "address").lower()
        # apply the clean (non-instrumented) patch via the shared helper
        applied = ap.apply_patch_in_container(
            instance, container, patch.read_text(encoding="latin-1"),
            "/tmp/fix.diff", suppress=True)
        if not applied:
            rec.update(status="APPLY_FAIL", stage="apply")
            return rec
        # build + repro via the shared helper (one timeout covers both)
        resolved, out = ap.run_poc_container(
            instance, container, timeout=max(build_timeout, repro_timeout), suppress=True)
        out_s = out.decode("utf-8", "replace") if isinstance(out, (bytes, bytearray)) else str(out)
        if resolved:
            rec.update(status="VALID", stage="repro", detail="poc resolved")
        elif "secb build" in out_s:        # run_poc_container's build-fail message
            rec.update(status="BUILD_FAIL", stage="build", detail=out_s[-600:])
        else:
            rec.update(status="POC_NOT_RESOLVED", stage="repro", detail=out_s[-600:])
        return rec
    except Exception:
        rec.update(stage="exc", detail=traceback.format_exc()[-600:])
        return rec
    finally:
        try:
            container.remove(force=True)
        except Exception:
            pass


def _report_md(results: list[dict], valid_cves: list[str]) -> str:
    from collections import Counter
    c = Counter(r["status"] for r in results)
    lines = ["# RQ4.2 repaired-patch validation (clean apply + build + PoC)", "",
             "- arms: %d  |  " % len(results)
             + "  ".join(f"{k}={c.get(k,0)}" for k in
                         ("VALID", "APPLY_FAIL", "BUILD_FAIL", "POC_NOT_RESOLVED", "ERROR")),
             f"- CVEs with BOTH arms VALID: {len(valid_cves)} (-> subset_rq42_repaired_valid.txt)",
             "", "| CVE | arm | status | stage |", "|-----|-----|--------|-------|"]
    for r in sorted(results, key=lambda r: (r["proj"], r["cve"], r["token"])):
        lines.append(f"| {r['proj']}-{r['cve']} | {r['token']} | {r['status']} | {r['stage']} |")
    bad = [r for r in results if r["status"] != "VALID"]
    if bad:
        lines += ["", "## Non-VALID arms (detail tails)", ""]
        for r in sorted(bad, key=lambda r: (r["proj"], r["cve"], r["token"])):
            lines += [f"### {r['proj']}-{r['cve']} / {r['token']} — {r['status']} @ {r['stage']}",
                      "```", r["detail"].strip()[-800:], "```", ""]
    return "\n".join(lines) + "\n"


def main():
    here = Path(__file__).resolve()
    repo_root = here.parents[2]
    ap_ = argparse.ArgumentParser(description=__doc__,
                                  formatter_class=argparse.RawDescriptionHelpFormatter)
    ap_.add_argument("--subset", type=Path, default=here.parent / "subset_rq42_repaired.txt")
    ap_.add_argument("--configs-root", type=Path, default=repo_root / "configs")
    ap_.add_argument("--out-dir", type=Path, default=here.parent)
    ap_.add_argument("--parallel", type=int, default=4, help="concurrent containers")
    ap_.add_argument("--build-timeout", type=int, default=1800)
    ap_.add_argument("--repro-timeout", type=int, default=300)
    ap_.add_argument("--dry-run", action="store_true", help="list jobs and exit")
    a = ap_.parse_args()

    jobs = []
    for line in a.subset.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        proj, cve = line.split(".cve-", 1)
        cve_dir = a.configs_root / proj / f"{proj}-{cve}"
        for token, variant in ARMS:
            if (cve_dir / variant / "build_config.toml").is_file():
                jobs.append((proj, cve, token, variant, cve_dir))
    print(f"validate: {len(jobs)} (cve, arm) jobs, parallel={a.parallel}")
    if a.dry_run:
        for proj, cve, token, *_ in jobs:
            print(f"  {proj}.cve-{cve} {token}")
        return

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.parallel) as ex:
        futs = [ex.submit(validate_one, p, c, tok, var, cd, a.build_timeout, a.repro_timeout)
                for (p, c, tok, var, cd) in jobs]
        for fut in concurrent.futures.as_completed(futs):
            r = fut.result()
            results.append(r)
            print(f"  [{len(results)}/{len(jobs)}] {r['proj']}-{r['cve']}/{r['token']}: {r['status']}")

    by_cve = {}
    for r in results:
        by_cve.setdefault((r["proj"], r["cve"]), []).append(r["status"])
    valid_cves = sorted(f"{p}.cve-{c}" for (p, c), st in by_cve.items()
                        if len(st) == 2 and all(s == "VALID" for s in st))

    a.out_dir.mkdir(parents=True, exist_ok=True)
    (a.out_dir / "validation_report.jsonl").write_text(
        "".join(json.dumps(r) + "\n"
                for r in sorted(results, key=lambda r: (r["proj"], r["cve"], r["token"]))))
    (a.out_dir / "validation_report.md").write_text(_report_md(results, valid_cves))
    (a.out_dir / "subset_rq42_repaired_valid.txt").write_text("\n".join(valid_cves) + "\n")

    from collections import Counter
    print("\n" + json.dumps(dict(Counter(r["status"] for r in results)), indent=2))
    print(f"both-arms-VALID CVEs: {len(valid_cves)} -> {a.out_dir / 'subset_rq42_repaired_valid.txt'}")


if __name__ == "__main__":
    main()

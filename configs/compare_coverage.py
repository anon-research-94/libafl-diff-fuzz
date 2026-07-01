#!/usr/bin/env python3
"""Compare a divergence finding's coverage to a seed's, per program version.

Both inputs are `.cov.json` files written by the fuzzer:
    {"v1": [edge ids...], "v2": [edge ids...], "map_size": N}

Patch-hunk markers live in the SAME bitmap at reserved high indices: hunk `i`
is written at edge index `map_size - 1 - i` (see the `/* PATCH_<i> */` lines
emitted by generate_instrumented_patches.py). When the marker count is known
(pass --markers N, or --config <runtime_config.toml> to read [gate] marker_count)
these reserved indices are pulled out of the edge set and reported as per-hunk
reachability. Unlike ordinary edge ids — which are per-binary hashes and NOT
comparable across v1/v2 — marker indices are a shared coordinate by construction,
so "which hunks the finding reaches vs the seed/PoC" is well defined.

Usage:
    compare_coverage.py <finding.cov.json> <seed.cov.json> [--markers N | --config TOML]

Prints, for v1 and v2 separately: edges in the finding, edges in the seed,
shared, new-in-finding, missing-from-finding, Jaccard similarity (markers
excluded), and — when markers are known — which patch hunks each side reached.
"""
import argparse
import json
import sys


def jaccard(a: set, b: set) -> float:
    union = a | b
    if not union:
        return 1.0
    return len(a & b) / len(union)


def marker_index_map(map_size: int, marker_count: int) -> dict:
    """Map reserved edge index -> hunk index. Hunk `i` is at map_size - 1 - i."""
    return {map_size - 1 - i: i for i in range(marker_count)}


def split_markers(edges, map_size, marker_count):
    """Partition an edge list into (real_edges: set, reached_hunks: set)."""
    if not marker_count:
        return set(edges), set()
    if map_size is None:
        raise ValueError("map_size is required to interpret markers")
    idx_to_hunk = marker_index_map(map_size, marker_count)
    real, hunks = set(), set()
    for e in edges:
        hunk = idx_to_hunk.get(e)
        if hunk is None:
            real.add(e)
        else:
            hunks.add(hunk)
    return real, hunks


def compare_version(finding_edges, seed_edges, map_size=None, marker_count=0):
    f, f_hunks = split_markers(finding_edges, map_size, marker_count)
    s, s_hunks = split_markers(seed_edges, map_size, marker_count)
    result = {
        "finding_edges": len(f),
        "seed_edges": len(s),
        "shared": len(f & s),
        "new_in_finding": sorted(f - s),
        "missing_from_finding": sorted(s - f),
        "jaccard": jaccard(f, s),
    }
    if marker_count:
        result["finding_hunks"] = sorted(f_hunks)
        result["seed_hunks"] = sorted(s_hunks)
        result["hunks_new_in_finding"] = sorted(f_hunks - s_hunks)
        result["hunks_missing_from_finding"] = sorted(s_hunks - f_hunks)
    return result


def compare(finding: dict, seed: dict, marker_count: int = 0) -> dict:
    map_size = finding.get("map_size")
    return {
        "v1": compare_version(finding.get("v1", []), seed.get("v1", []), map_size, marker_count),
        "v2": compare_version(finding.get("v2", []), seed.get("v2", []), map_size, marker_count),
    }


def marker_count_from_config(path: str) -> int:
    import tomllib
    with open(path, "rb") as f:
        data = tomllib.load(f)
    return int(data.get("gate", {}).get("marker_count", 0))


def main(argv):
    p = argparse.ArgumentParser(
        description="Compare a divergence finding's coverage to a seed's, per program version.")
    p.add_argument("finding", help="finding .cov.json")
    p.add_argument("seed", help="seed/PoC baseline .cov.json")
    g = p.add_mutually_exclusive_group()
    g.add_argument("-m", "--markers", type=int, metavar="N",
                   help="number of patch-hunk markers (gate.marker_count from the config)")
    g.add_argument("-c", "--config", metavar="TOML",
                   help="runtime_config.toml to read [gate] marker_count from")
    args = p.parse_args(argv[1:])

    with open(args.finding) as f:
        finding = json.load(f)
    with open(args.seed) as f:
        seed = json.load(f)

    if args.config is not None:
        marker_count = marker_count_from_config(args.config)
    elif args.markers is not None:
        marker_count = args.markers
    else:
        marker_count = 0

    result = compare(finding, seed, marker_count)
    for ver in ("v1", "v2"):
        r = result[ver]
        line = (f"[{ver}] finding={r['finding_edges']} seed={r['seed_edges']} "
                f"shared={r['shared']} new={len(r['new_in_finding'])} "
                f"missing={len(r['missing_from_finding'])} jaccard={r['jaccard']:.4f}")
        if marker_count:
            line += (f" | hunks finding={r['finding_hunks']} seed={r['seed_hunks']} "
                     f"new={r['hunks_new_in_finding']} missing={r['hunks_missing_from_finding']}")
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

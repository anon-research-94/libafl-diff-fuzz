import compare_coverage as cc


def test_jaccard_identical():
    assert cc.jaccard({1, 2, 3}, {1, 2, 3}) == 1.0


def test_jaccard_disjoint():
    assert cc.jaccard({1, 2}, {3, 4}) == 0.0


def test_jaccard_empty_both_is_one():
    assert cc.jaccard(set(), set()) == 1.0


def test_compare_version_new_and_missing():
    r = cc.compare_version([1, 2, 3, 4], [2, 3, 9])
    assert r["finding_edges"] == 4
    assert r["seed_edges"] == 3
    assert r["shared"] == 2
    assert r["new_in_finding"] == [1, 4]
    assert r["missing_from_finding"] == [9]
    assert abs(r["jaccard"] - 2 / 5) < 1e-9


def test_compare_both_versions():
    finding = {"v1": [1, 2], "v2": [5, 6, 7]}
    seed = {"v1": [2], "v2": [5]}
    out = cc.compare(finding, seed)
    assert out["v1"]["new_in_finding"] == [1]
    assert out["v2"]["new_in_finding"] == [6, 7]


def test_marker_index_map():
    # map_size 16, 2 markers -> hunk 0 at index 15, hunk 1 at index 14
    assert cc.marker_index_map(16, 2) == {15: 0, 14: 1}


def test_split_markers_separates_hunks_from_edges():
    real, hunks = cc.split_markers([1, 2, 15], 16, 2)
    assert real == {1, 2}
    assert hunks == {0}


def test_split_markers_no_markers_returns_all_edges():
    real, hunks = cc.split_markers([1, 2, 3], 16, 0)
    assert real == {1, 2, 3}
    assert hunks == set()


def test_compare_version_reports_hunks_and_excludes_markers():
    # map_size 16, 2 markers: index 15 = hunk 0, index 14 = hunk 1
    r = cc.compare_version([1, 2, 15], [1, 14], map_size=16, marker_count=2)
    assert r["finding_hunks"] == [0]
    assert r["seed_hunks"] == [1]
    assert r["hunks_new_in_finding"] == [0]
    assert r["hunks_missing_from_finding"] == [1]
    # marker indices excluded from edge stats: finding {1,2}, seed {1}
    assert r["finding_edges"] == 2
    assert r["seed_edges"] == 1
    assert abs(r["jaccard"] - 0.5) < 1e-9


def test_compare_passes_marker_count_through():
    finding = {"v1": [1, 15], "v2": [5, 6], "map_size": 16}
    seed = {"v1": [15], "v2": [5], "map_size": 16}
    out = cc.compare(finding, seed, marker_count=1)
    assert out["v1"]["finding_hunks"] == [0]
    assert out["v1"]["seed_hunks"] == [0]
    assert out["v2"]["finding_hunks"] == []


def test_marker_count_from_config():
    import os
    import tempfile
    content = '[gate]\nmarker_count = 3\nmode = "any"\n[fuzzer]\nmap_size = 65536\n'
    with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
        f.write(content)
        path = f.name
    try:
        assert cc.marker_count_from_config(path) == 3
    finally:
        os.unlink(path)

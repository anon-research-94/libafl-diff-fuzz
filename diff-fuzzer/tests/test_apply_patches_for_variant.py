import subprocess
from pathlib import Path
import importlib.util

REPO = Path(__file__).resolve().parents[1]

def _load_build_harness():
    spec = importlib.util.spec_from_file_location("build_harness", REPO / "build_harness.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def _git(args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def _init_repo(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    _git(["init"], src)
    _git(["config", "user.email", "t@t"], src)
    _git(["config", "user.name", "t"], src)
    (src / "a.c").write_text("int a;\nint b;\nint c;\nint d;\nint e;\n", encoding="latin-1")
    _git(["add", "a.c"], src)
    _git(["commit", "-m", "base"], src)
    return src

def _make_diff(src, line3, out):
    # Real `git diff` of a.c (carries index/blob lines so --3way engages), then revert.
    (src / "a.c").write_text(f"int a;\nint b;\n{line3}\nint d;\nint e;\n", encoding="latin-1")
    out.write_text(subprocess.run(["git", "diff", "a.c"], cwd=src, check=True,
                                  capture_output=True, text=True).stdout, encoding="latin-1")
    _git(["checkout", "--", "a.c"], src)

def _unmerged(src):
    return subprocess.run(["git", "ls-files", "-u"], cwd=src,
                          capture_output=True, text=True).stdout.strip()

def test_secondary_failure_leaves_tree_compilable(tmp_path):
    bh = _load_build_harness()
    src = _init_repo(tmp_path)

    # Primary and secondary edit the same line differently, so the secondary's
    # --3way merge conflicts after primary applies (the bug: unfixed code left
    # <<<<<<< markers in a.c, breaking the compile).
    primary = tmp_path / "primary.instr.diff"
    secondary = tmp_path / "secondary.markers.diff"
    _make_diff(src, "int c; /* primary */", primary)
    _make_diff(src, "int c; /* secondary */", secondary)

    applied = bh.apply_patches_for_variant(src, primary, secondary, variant_map_size=65536)

    text = (src / "a.c").read_text(encoding="latin-1")
    assert "<<<<<<<" not in text, "conflict markers must not be left in the tree"
    assert "/* primary */" in text, "primary edit must survive"
    assert secondary not in applied, "secondary should be reported as not applied"
    assert _unmerged(src) == "", "git index must have no unmerged entries after restore"

def test_secondary_failure_drops_newly_created_file(tmp_path):
    # Secondary conflicts on a.c AND adds new.c, so the restore must remove the
    # new file (the snapshot-is-None branch) and leave a clean index.
    bh = _load_build_harness()
    src = _init_repo(tmp_path)

    primary = tmp_path / "primary.instr.diff"
    secondary = tmp_path / "secondary.markers.diff"
    _make_diff(src, "int c; /* primary */", primary)

    (src / "a.c").write_text("int a;\nint b;\nint c; /* secondary */\nint d;\nint e;\n", encoding="latin-1")
    (src / "new.c").write_text("int z;\n", encoding="latin-1")
    _git(["add", "-N", "new.c"], src)
    secondary.write_text(subprocess.run(["git", "diff", "a.c", "new.c"], cwd=src, check=True,
                                        capture_output=True, text=True).stdout, encoding="latin-1")
    _git(["checkout", "--", "a.c"], src)
    _git(["reset", "-q", "--", "new.c"], src)
    (src / "new.c").unlink()

    applied = bh.apply_patches_for_variant(src, primary, secondary, variant_map_size=65536)

    assert not (src / "new.c").exists(), "new file from a failed secondary must be removed"
    assert "<<<<<<<" not in (src / "a.c").read_text(encoding="latin-1")
    assert secondary not in applied
    assert _unmerged(src) == "", "git index must have no unmerged entries after restore"

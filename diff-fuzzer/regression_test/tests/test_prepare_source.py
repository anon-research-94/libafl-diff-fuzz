import json
import sys
from pathlib import Path
# prepare_source imports build_harness; both dirs must be importable on the host.
RT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RT / "in_container"))
sys.path.insert(0, str(RT.parent))            # diff-fuzzer/ (build_harness.py)
import prepare_source as ps


def _cfg(tmp_path, map_size=131072):
    src = tmp_path / "src"; src.mkdir()
    cfg = tmp_path / "bc.json"
    cfg.write_text(json.dumps({"source": {"src_dir": str(src)},
                               "harness": {"map_size": map_size}}))
    return cfg, src


def test_instrumented_applies_variant_and_injects(tmp_path, monkeypatch):
    cfg, src = _cfg(tmp_path, map_size=131072)
    variant = tmp_path / "dev_patch.instr.diff"; variant.write_text("x")
    calls = {}
    monkeypatch.setattr(ps.bh, "run", lambda *a, **k: calls.setdefault("reset", a))
    monkeypatch.setattr(ps.bh, "apply_patches_for_variant",
                        lambda s, prim, sec, ms: calls.update(apply=(Path(prim).name, sec, ms)) or [prim])
    monkeypatch.setattr(ps.bh, "files_modified_by_patches", lambda applied: ["f.c"])
    monkeypatch.setattr(ps.bh, "ensure_constructor_in_modified_files",
                        lambda s, files: calls.update(inject=list(files)))
    rc = ps.main([str(cfg), "patched", "instrumented", str(variant)])
    assert rc == 0
    assert calls["apply"] == ("dev_patch.instr.diff", None, 131072)
    assert calls["inject"] == ["f.c"]


def test_instrumented_requires_variant(tmp_path, monkeypatch):
    cfg, src = _cfg(tmp_path)
    monkeypatch.setattr(ps.bh, "run", lambda *a, **k: None)   # stub the git reset
    import pytest
    with pytest.raises(SystemExit):
        ps.main([str(cfg), "vuln", "instrumented", "none"])

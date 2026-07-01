import sys
from pathlib import Path
from multiprocessing import cpu_count
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))  # diff-fuzzer/ (build_harness.py)
import build_harness as bh


def test_build_jobs_env_override(monkeypatch):
    monkeypatch.setenv("DFW_BUILD_JOBS", "3")
    assert bh._build_jobs() == 3


def test_build_jobs_default_is_cpu_count(monkeypatch):
    monkeypatch.delenv("DFW_BUILD_JOBS", raising=False)
    assert bh._build_jobs() == cpu_count()


def test_build_jobs_invalid_falls_back(monkeypatch):
    monkeypatch.setenv("DFW_BUILD_JOBS", "garbage")
    assert bh._build_jobs() == cpu_count()

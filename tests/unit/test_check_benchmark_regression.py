"""
Tests for the same-job A/B mode of scripts/check_benchmark_regression.py.

The CI benchmark gate used to compare one measurement on a GitHub runner with a
baseline recorded on a different runner run; the same code measured anywhere
from 4.5 ms to 24 ms per call there, so the gate failed with no code change.
``--against REF`` measures REF and the current code alternately on the same
machine instead.

These tests build a throw-away git repository whose benchmark returns a number
read from ``latency.txt``, so every outcome is deterministic and fast; the real
stamp benchmark is exercised by CI and by tests/benchmarks.
"""
from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

_spec = importlib.util.spec_from_file_location(
    "check_benchmark_regression", ROOT / "scripts" / "check_benchmark_regression.py"
)
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

FAKE_BENCHMARK = '''\
from pathlib import Path


def run_benchmark(n_entries=200):
    root = Path(__file__).resolve().parents[2]
    text = (root / "latency.txt").read_text().strip()
    if text == "boom":
        raise RuntimeError("benchmark exploded")
    value = float(text)
    return {"mean_seconds": value, "median_seconds": value}
'''


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@example.com", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def _commit(repo: Path, latency: str, *, with_benchmark: bool = True, message: str = "c") -> None:
    (repo / "latency.txt").write_text(latency + "\n")
    bench_dir = repo / "tests" / "benchmarks"
    if with_benchmark:
        bench_dir.mkdir(parents=True, exist_ok=True)
        (bench_dir / "test_bench_stamp.py").write_text(FAKE_BENCHMARK)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "--allow-empty", "-m", message)


@pytest.fixture
def repo(tmp_path) -> Path:
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q")
    return path


def _run(repo: Path, ref: str = "HEAD~1", threshold: float = 0.5, runs: int = 2) -> int:
    return checker.check_against_ref(ref, threshold, runs, repo_root=repo)


# --------------------------------------------------------------------------
# evaluate_ab (pure decision logic)
# --------------------------------------------------------------------------

def test_equal_medians_are_not_a_regression():
    regressed, head, base, pct = checker.evaluate_ab([0.004] * 3, [0.004] * 3, 0.5)
    assert regressed is False
    assert head == base == 0.004
    assert pct == 0


def test_slowdown_beyond_threshold_is_a_regression():
    regressed, _, _, pct = checker.evaluate_ab([0.009] * 3, [0.004] * 3, 0.5)
    assert regressed is True
    assert pct == pytest.approx(125.0)


def test_slowdown_within_threshold_is_tolerated():
    assert checker.evaluate_ab([0.0055] * 3, [0.004] * 3, 0.5)[0] is False


def test_speedup_is_never_a_regression():
    regressed, _, _, pct = checker.evaluate_ab([0.002] * 3, [0.004] * 3, 0.5)
    assert regressed is False
    assert pct < 0


def test_one_slow_run_cannot_decide_the_outcome():
    # A single stalled run (noisy neighbour, disk hiccup) on either side.
    assert checker.evaluate_ab([0.004, 0.004, 0.004, 0.004, 0.1], [0.004] * 5, 0.5)[0] is False
    assert checker.evaluate_ab([0.004] * 5, [0.004, 0.004, 0.004, 0.004, 0.1], 0.5)[0] is False


def test_zero_base_does_not_divide_by_zero():
    regressed, _, _, pct = checker.evaluate_ab([0.004], [0.0], 0.5)
    assert pct == 0.0
    assert regressed is True  # anything is slower than zero; reported without crashing


# --------------------------------------------------------------------------
# check_against_ref against a real (temporary) git history
# --------------------------------------------------------------------------

def test_unchanged_code_passes(repo):
    _commit(repo, "0.004")
    _commit(repo, "0.004")
    assert _run(repo) == 0


def test_real_slowdown_fails(repo, capsys):
    _commit(repo, "0.004")
    _commit(repo, "0.020")
    assert _run(repo) == 1
    out = capsys.readouterr()
    assert "REGRESSED" in out.out
    assert "slower than HEAD~1" in out.err


def test_improvement_passes(repo):
    _commit(repo, "0.004")
    _commit(repo, "0.002")
    assert _run(repo) == 0


def test_slowdown_within_threshold_passes_but_is_enforced_when_tighter(repo):
    _commit(repo, "0.004")
    _commit(repo, "0.0055")  # +37.5%
    assert _run(repo, threshold=0.5) == 0
    assert _run(repo, threshold=0.2) == 1


def test_compares_against_the_requested_ref_not_just_the_parent(repo):
    _commit(repo, "0.004", message="fast")
    _commit(repo, "0.020", message="slow")
    _commit(repo, "0.020", message="still slow")
    assert _run(repo, ref="HEAD~1") == 0          # same as its parent
    assert _run(repo, ref="HEAD~2") == 1          # slower than two commits ago


def test_unresolvable_ref_is_skipped_not_failed(repo, capsys):
    _commit(repo, "0.004")
    assert _run(repo, ref="no-such-ref") == 0
    assert "not a failure" in capsys.readouterr().err


def test_first_commit_has_no_parent_and_is_skipped(repo):
    _commit(repo, "0.004")
    assert _run(repo, ref="HEAD~1") == 0


def test_base_without_a_benchmark_is_skipped_not_failed(repo, capsys):
    _commit(repo, "0.004", with_benchmark=False)
    _commit(repo, "0.004", with_benchmark=True)
    assert _run(repo) == 0
    assert "not a failure" in capsys.readouterr().err


def test_benchmark_that_crashes_on_current_code_fails(repo, capsys):
    _commit(repo, "0.004")
    _commit(repo, "boom")
    assert _run(repo) == 1
    assert "could not be run" in capsys.readouterr().err


def test_temporary_worktree_is_removed_afterwards(repo):
    _commit(repo, "0.004")
    _commit(repo, "0.004")
    _run(repo)
    worktrees = [line for line in _git(repo, "worktree", "list").splitlines() if line.strip()]
    assert len(worktrees) == 1


def test_temporary_worktree_is_removed_even_after_a_failure(repo):
    _commit(repo, "0.004")
    _commit(repo, "0.020")
    assert _run(repo) == 1
    assert len(_git(repo, "worktree", "list").splitlines()) == 1


def test_each_side_is_measured_the_same_number_of_times_and_order_alternates(repo, monkeypatch):
    _commit(repo, "0.004")
    _commit(repo, "0.004")
    sides = []

    def fake_measure(root, metric_key, n_entries=200, timeout=300):
        sides.append("head" if Path(root) == repo else "base")
        return 0.004

    monkeypatch.setattr(checker, "_measure_in_tree", fake_measure)
    assert _run(repo, runs=4) == 0
    assert sides.count("head") == sides.count("base") == 4
    # Alternating start order, so load drift over the job does not favour a side.
    assert sides[:4] == ["head", "base", "base", "head"]


def test_a_failed_measurement_on_one_run_does_not_sink_the_comparison(repo, monkeypatch):
    _commit(repo, "0.004")
    _commit(repo, "0.004")
    calls = {"n": 0}

    def flaky(root, metric_key, n_entries=200, timeout=300):
        calls["n"] += 1
        return None if calls["n"] == 1 else 0.004

    monkeypatch.setattr(checker, "_measure_in_tree", flaky)
    assert _run(repo, runs=3) == 0


# --------------------------------------------------------------------------
# command line
# --------------------------------------------------------------------------

def test_cli_against_mode_returns_the_comparison_result(repo, monkeypatch):
    _commit(repo, "0.004")
    _commit(repo, "0.020")
    monkeypatch.setattr(checker, "REPO_ROOT", repo)
    monkeypatch.setattr(checker.sys, "argv", ["check", "--against", "HEAD~1", "--runs", "2"])
    # check_against_ref's default repo_root was bound at definition time, so
    # route the CLI through it explicitly the same way main() does.
    original = checker.check_against_ref
    monkeypatch.setattr(
        checker,
        "check_against_ref",
        lambda ref, threshold, runs: original(ref, threshold, runs, repo_root=repo),
    )
    assert checker.main() == 1


def test_cli_runs_below_one_are_clamped(repo, monkeypatch):
    _commit(repo, "0.004")
    _commit(repo, "0.004")
    seen = {}

    def spy(ref, threshold, runs):
        seen["runs"] = runs
        return 0

    monkeypatch.setattr(checker, "check_against_ref", spy)
    monkeypatch.setattr(checker.sys, "argv", ["check", "--against", "HEAD~1", "--runs", "0"])
    assert checker.main() == 0
    assert seen["runs"] == 1

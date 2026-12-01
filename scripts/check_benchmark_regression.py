#!/usr/bin/env python3
"""
Compares fresh benchmark results against a committed baseline and fails
if any tracked metric regresses beyond an allowed threshold.

Design principle (see conversation with the user, who correctly pointed
out benchmark ABSOLUTE numbers are machine-dependent -- a laptop, a
Codespaces runner, and a CI runner will never produce the same raw
ops/sec, and that's expected, not a bug): this script does NOT compare
across machines. It compares a fresh run against a *baseline recorded on
that same machine* (a different CI runner run is NOT the same machine:
on GitHub Actions the same code measured anywhere from 4.5 ms to 24 ms per
call between runs, which is why CI uses --against). The baseline file is
regenerated locally per-environment via each benchmark's `__main__` block
(see tests/benchmarks/test_bench_stamp.py) -- CI's baseline is whatever
was last committed from a CI run, not from a contributor's laptop.

Two modes:

1. Committed baseline (default): re-runs the benchmark and compares it with
   the JSON baseline file. Only meaningful when the baseline was recorded on
   the same machine; a baseline recorded on one CI runner and checked on
   another produced false failures (the same code measured anywhere between
   4.5 ms and 24 ms per call on GitHub-hosted runners).

2. Same-job A/B (--against REF): measures the code at REF (for example the
   previous commit, HEAD~1) and the current code alternately, several times,
   on the machine running this script, and compares the medians. Runner noise
   hits both sides alike, so a failure means the change itself got slower.
   This is what CI uses.

Usage:
    python3 scripts/check_benchmark_regression.py [--threshold 0.5]
    python3 scripts/check_benchmark_regression.py --against HEAD~1 [--runs 5]

Exit code 0: no regression (or no baseline yet to compare against --
first run on a new machine/runner is never a failure, it just seeds
data for next time to compare against).
Exit code 1: a tracked metric regressed beyond the threshold.
"""
from __future__ import annotations

import argparse
import json
import shutil
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULT_MARKER = "@@YOMI_BENCH_RESULT@@"

BENCHMARKS_DIR = Path(__file__).resolve().parent.parent / "tests" / "benchmarks"

TRACKED_BENCHMARKS = [
    {
        "name": "ImmutableStamp.record_action mean latency",
        "baseline_file": BENCHMARKS_DIR / "baseline_stamp_record_action.json",
        "metric_key": "mean_seconds",
        "direction": "lower_is_better",
    },
]


def _run_benchmark_fresh(baseline_file: Path) -> dict | None:
    """
    Re-runs the benchmark that produced this baseline file, fresh, right
    now, rather than trusting a possibly-stale value already on disk from
    a previous test run in this same CI job. Imports the benchmark
    module's own run_benchmark() function directly.
    """
    if baseline_file.name == "baseline_stamp_record_action.json":
        sys.path.insert(0, str(BENCHMARKS_DIR.parent.parent))
        from tests.benchmarks.test_bench_stamp import run_benchmark

        return run_benchmark(n_entries=200)
    return None


def _measure_in_tree(root: Path, metric_key: str, n_entries: int = 200, timeout: int = 300):
    """Runs the stamp benchmark of the code checked out at `root` in a fresh
    interpreter and returns `metric_key`, or None if it cannot be measured
    (benchmark absent at that commit, import error, timeout)."""
    code = (
        "import contextlib, io, json, sys\n"
        "root = sys.argv[1]\n"
        "sys.path.insert(0, root)\n"
        "sink = io.StringIO()\n"
        "with contextlib.redirect_stdout(sink):\n"
        "    from tests.benchmarks.test_bench_stamp import run_benchmark\n"
        "    result = run_benchmark(n_entries=int(sys.argv[2]))\n"
        f"print({RESULT_MARKER!r} + ' ' + json.dumps(result))\n"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-c", code, str(root), str(n_entries)],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return None
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith(RESULT_MARKER):
            try:
                return float(json.loads(line[len(RESULT_MARKER):].strip())[metric_key])
            except (ValueError, KeyError, TypeError):
                return None
    return None


def evaluate_ab(head_values: list[float], base_values: list[float], threshold: float):
    """Compares medians. Returns (regressed, head_median, base_median, pct_change).

    The median of several interleaved runs is used on both sides so a single
    slow run (noisy neighbour, disk stall) cannot decide the outcome."""
    head_median = statistics.median(head_values)
    base_median = statistics.median(base_values)
    pct_change = ((head_median - base_median) / base_median) * 100 if base_median else 0.0
    regressed = head_median > base_median * (1 + threshold)
    return regressed, head_median, base_median, pct_change


def check_against_ref(
    ref: str,
    threshold: float,
    runs: int,
    repo_root: Path = REPO_ROOT,
    metric_key: str = "mean_seconds",
) -> int:
    """Same-job A/B of the code at `ref` versus the checked-out code."""
    tag = "[check_benchmark_regression]"
    resolved = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
    )
    if resolved.returncode != 0 or not resolved.stdout.strip():
        print(
            f"{tag} Cannot resolve '{ref}' (shallow checkout or first commit?) "
            "-- skipping A/B comparison, not a failure.",
            file=sys.stderr,
        )
        return 0
    base_sha = resolved.stdout.strip()

    workdir = Path(tempfile.mkdtemp(prefix="yomi_bench_base_"))
    base_tree = workdir / "base"
    try:
        added = subprocess.run(
            ["git", "worktree", "add", "--detach", str(base_tree), base_sha],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
        )
        if added.returncode != 0:
            print(
                f"{tag} Could not check out {ref} ({added.stderr.strip()}) "
                "-- skipping A/B comparison, not a failure.",
                file=sys.stderr,
            )
            return 0

        head_values: list[float] = []
        base_values: list[float] = []
        for i in range(runs):
            # Alternate which side goes first so drift in machine load over
            # the job does not systematically favour one of them.
            order = [("head", repo_root), ("base", base_tree)]
            if i % 2 == 1:
                order.reverse()
            for side, root in order:
                value = _measure_in_tree(root, metric_key)
                if value is not None:
                    (head_values if side == "head" else base_values).append(value)

        if not head_values:
            print(f"{tag} FAIL: the benchmark could not be run on the current code.", file=sys.stderr)
            return 1
        if not base_values:
            print(
                f"{tag} The benchmark does not exist or does not run at {ref} "
                "-- skipping A/B comparison, not a failure.",
                file=sys.stderr,
            )
            return 0

        regressed, head_median, base_median, pct = evaluate_ab(head_values, base_values, threshold)
        fmt = lambda values: ", ".join(f"{v * 1000:.2f}" for v in values)
        print(f"{tag} base ({ref} = {base_sha[:8]}) runs, ms: {fmt(base_values)}")
        print(f"{tag} head runs, ms:                         {fmt(head_values)}")
        status = "REGRESSED" if regressed else "OK"
        print(
            f"{tag} {metric_key} median: base={base_median:.6f} head={head_median:.6f} "
            f"change={pct:+.1f}% (threshold={threshold * 100:.0f}%) -> {status}"
        )
        if regressed:
            print(
                f"{tag} FAIL: the current code is slower than {ref} on this same runner.",
                file=sys.stderr,
            )
            return 1
        print(f"{tag} PASS: no regression versus {ref}.", file=sys.stderr)
        return 0
    finally:
        subprocess.run(
            ["git", "worktree", "remove", "--force", str(base_tree)],
            cwd=str(repo_root),
            capture_output=True,
        )
        shutil.rmtree(workdir, ignore_errors=True)


def check_regression(threshold: float) -> int:
    any_regression = False
    any_baseline_missing = False

    for bench in TRACKED_BENCHMARKS:
        name = bench["name"]
        baseline_file = bench["baseline_file"]
        metric_key = bench["metric_key"]
        direction = bench["direction"]

        if not baseline_file.exists():
            print(
                f"[check_benchmark_regression] No baseline yet for '{name}' "
                f"({baseline_file.name}) -- skipping, not a failure. "
                f"Run the benchmark's __main__ block on this machine/runner "
                f"once to seed one.",
                file=sys.stderr,
            )
            any_baseline_missing = True
            continue

        baseline = json.loads(baseline_file.read_text())
        baseline_value = baseline.get(metric_key)
        if baseline_value is None:
            print(
                f"[check_benchmark_regression] Baseline for '{name}' exists "
                f"but has no '{metric_key}' key -- skipping.",
                file=sys.stderr,
            )
            continue

        current = _run_benchmark_fresh(baseline_file)
        if current is None:
            print(
                f"[check_benchmark_regression] Don't know how to re-run "
                f"benchmark for '{name}' -- skipping.",
                file=sys.stderr,
            )
            continue
        current_value = current[metric_key]

        if direction == "lower_is_better":
            allowed_max = baseline_value * (1 + threshold)
            regressed = current_value > allowed_max
            pct_change = ((current_value - baseline_value) / baseline_value) * 100
        else:
            allowed_min = baseline_value * (1 - threshold)
            regressed = current_value < allowed_min
            pct_change = ((baseline_value - current_value) / baseline_value) * 100

        status = "REGRESSED" if regressed else "OK"
        print(
            f"[check_benchmark_regression] {name}: baseline={baseline_value:.6f} "
            f"current={current_value:.6f} change={pct_change:+.1f}% "
            f"(threshold={threshold*100:.0f}%) -> {status}"
        )

        if regressed:
            any_regression = True

    if any_regression:
        print(
            "[check_benchmark_regression] FAIL: one or more benchmarks "
            "regressed beyond the allowed threshold.",
            file=sys.stderr,
        )
        return 1

    if any_baseline_missing:
        print(
            "[check_benchmark_regression] PASS (with missing baselines -- "
            "not a failure, but consider seeding them).",
            file=sys.stderr,
        )
    else:
        print("[check_benchmark_regression] PASS: no regressions.", file=sys.stderr)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.5,
        help="Allowed fractional regression before failing (default 0.5 = 50%%). "
        "Deliberately generous: CI runners have noisy, shared CPU allocation, "
        "so a tight threshold would produce false-positive failures unrelated "
        "to real code regressions.",
    )
    parser.add_argument(
        "--against",
        metavar="REF",
        help="Compare against the code at this git ref (e.g. HEAD~1) measured "
        "in the same job instead of against the committed baseline file.",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=5,
        help="Interleaved measurements per side in --against mode (default 5).",
    )
    args = parser.parse_args()
    if args.against:
        return check_against_ref(args.against, args.threshold, max(1, args.runs))
    return check_regression(args.threshold)


if __name__ == "__main__":
    sys.exit(main())

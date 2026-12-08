#!/usr/bin/env python3
"""Compares two Command benchmark summaries (agentux-command-benchmark.v1,
written by qualification/benchmark.sh), scenario by scenario at each
concurrency both measured, and flags regressions.

    python benchmarks/compare.py BASELINE.json CURRENT.json [--fail-on-regression]

A scenario regressed when its throughput fell below (1 - tolerance) of the
baseline's, its p95 latency rose above (1 + tolerance) of the baseline's and
by more than --min-latency-ms (so microsecond noise is not a regression), or
it failed requests the baseline did not. Results measured on different
hardware are compared but said to be so: they are not a regression signal.
"""

import argparse
import json
import sys
from pathlib import Path

SCHEMA = "agentux-command-benchmark.v1"


def load(path):
    summary = json.loads(Path(path).read_text())
    if summary.get("schemaVersion") != SCHEMA:
        raise ValueError(f"{path}: not an {SCHEMA} summary")
    return summary


def points(summary):
    found = {}
    for step in summary.get("steps", []):
        for scenario in step.get("scenarios", []):
            found[(step["concurrency"], scenario["name"])] = scenario
    return found


def same_hardware(a, b):
    keys = ("cpu", "cores", "memory", "arch")
    return all(a.get("host", {}).get(k) == b.get("host", {}).get(k) for k in keys)


def compare(baseline, current, tolerance=0.25, min_latency_ms=5.0):
    rows = []
    base, now = points(baseline), points(current)
    for key in sorted(set(base) & set(now)):
        b, c = base[key], now[key]
        problems = []
        if b.get("throughput") and c.get("throughput") is not None and c["throughput"] < (1 - tolerance) * b["throughput"]:
            problems.append("throughput")
        bp95, cp95 = b.get("p95"), c.get("p95")
        if bp95 is not None and cp95 is not None and cp95 > (1 + tolerance) * bp95 and cp95 - bp95 > min_latency_ms:
            problems.append("p95")
        if c.get("errors", 0) > 0 and b.get("errors", 0) == 0:
            problems.append("errors")
        rows.append({"concurrency": key[0], "scenario": key[1],
                     "baseline": {k: b.get(k) for k in ("throughput", "p95", "errors")},
                     "current": {k: c.get(k) for k in ("throughput", "p95", "errors")},
                     "regressions": problems})
    return {"sameHardware": same_hardware(baseline, current),
            "baseline": baseline.get("command", {}).get("image"),
            "current": current.get("command", {}).get("image"),
            "tolerance": tolerance, "rows": rows,
            "regressed": [f"{r['scenario']}@{r['concurrency']}: {', '.join(r['regressions'])}" for r in rows if r["regressions"]]}


def markdown(result):
    lines = [f"Benchmark: {result['current']} against {result['baseline']}"]
    if not result["sameHardware"]:
        lines.append("")
        lines.append("**Different hardware**: these differences are not a regression signal.")
    lines += ["", "| Scenario | Concurrency | Throughput (req/s) | p95 (ms) | Errors | Regression |",
              "|---|---|---|---|---|---|"]
    for r in result["rows"]:
        b, c = r["baseline"], r["current"]
        lines.append(f"| {r['scenario']} | {r['concurrency']} | {b['throughput']} → {c['throughput']} | "
                     f"{b['p95']} → {c['p95']} | {b['errors']} → {c['errors']} | {', '.join(r['regressions']) or '-'} |")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("baseline")
    parser.add_argument("current")
    parser.add_argument("--tolerance", type=float, default=0.25)
    parser.add_argument("--min-latency-ms", type=float, default=5.0)
    parser.add_argument("--json", type=Path, help="also write the comparison here")
    parser.add_argument("--fail-on-regression", action="store_true",
                        help="exit 1 on a regression measured on the same hardware")
    args = parser.parse_args(argv)
    result = compare(load(args.baseline), load(args.current), args.tolerance, args.min_latency_ms)
    print(markdown(result))
    if args.json:
        args.json.write_text(json.dumps(result, indent=2))
    if args.fail_on_regression and result["sameHardware"] and result["regressed"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

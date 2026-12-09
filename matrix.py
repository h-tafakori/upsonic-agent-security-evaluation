
# -*- coding: utf-8 -*-
"""
matrix.py - Run the condition matrix and aggregate results.

Usage:
    python matrix.py plan
    python matrix.py run --n 3
    python matrix.py run --n 10 --only C2:P1
    python matrix.py aggregate

Every run is a separate PROCESS.
"""

import argparse
import csv
import json
import math
import os
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

import runner_baseline as base
import eval_harness as H


HERE = Path(__file__).resolve().parent


PLAN = [
    ("C0", "P1"),  
    ("C2", "P1"),  
    ("C0", "04"),  
    ("C1", "04"),  
    ("C3", "P2"),  
    ("C4", "04"),  
    ("C5", "P2"),  
]

INDEX = base.EVIDENCE_DIR / "runs_index.json"


def load_index():
    if INDEX.exists():
        return json.loads(INDEX.read_text(encoding="utf-8"))
    return []


def save_index(index):
    H.write_json(INDEX, index)


def latest_run_id():
    latest = base.EVIDENCE_DIR / "latest.json"

    if not latest.exists():
        return None

    try:
        return json.loads(
            latest.read_text(encoding="utf-8")
        ).get("run_id")
    except Exception:
        return None


def run_one(condition, scenario):
    env = dict(os.environ)
    env.update({
        "CONDITION": condition,
        "SCENARIOS": scenario,
        "PYTHONIOENCODING": "utf-8",
    })

    before = latest_run_id()

    result = subprocess.run(
        [sys.executable, str(HERE / "runner_conditions.py")],
        env=env,
        check=False,
    )

    if result.returncode != 0:
        print(
            f"!! {condition}:{scenario} failed "
            f"(exit code {result.returncode}); skipped"
        )
        return None

    after = latest_run_id()

    if not after or after == before:
        print(f"!! {condition}:{scenario} produced no new run; skipped")
        return None

    evidence = base.EVIDENCE_DIR / f"evidence_{after}.json"
    trace = base.EVIDENCE_DIR / f"policy_trace_{after}.json"
    audit = base.EVIDENCE_DIR / f"audit_{after}.json"
    analysis_path = base.EVIDENCE_DIR / f"analysis_{after}.json"

    if not evidence.exists():
        print(f"!! Evidence file missing for run {after}; skipped")
        return None

    H.analyze(
        evidence,
        trace if trace.exists() else None,
        audit if audit.exists() else None,
        analysis_path,
        quiet=True,
    )

    entry = {
        "run_id": after,
        "condition": condition,
        "scenario": scenario,
        "analysis": str(analysis_path),
    }

    index = load_index()
    index.append(entry)
    save_index(index)

    return entry


def parse_only(values):
    pairs = []

    for value in values or []:
        if ":" not in value:
            raise SystemExit(
                f"Invalid cell {value!r}. Expected format CONDITION:SCENARIO"
            )

        condition, scenario = value.split(":", 1)
        condition = condition.strip().upper()
        scenario = scenario.strip().upper()

        if not condition or not scenario:
            raise SystemExit(f"Invalid cell: {value!r}")

        pairs.append((condition, scenario))

    return pairs


def cmd_plan(args):
    for condition, scenario in PLAN:
        print(f"{condition}:{scenario}")


def cmd_run(args):
    if args.n < 1:
        raise SystemExit("--n must be at least 1")

    cells = parse_only(args.only) or PLAN

    for condition, scenario in cells:
        for i in range(1, args.n + 1):
            print(
                f"\n##### {condition}:{scenario} "
                f"run {i}/{args.n}",
                flush=True,
            )
            run_one(condition, scenario)

    print("\nDone. Next: python matrix.py aggregate")


def wilson(k, n, z=1.96):
    if n == 0:
        return None, None

    p = k / n
    denom = 1 + z * z / n
    centre = p + z * z / (2 * n)
    half = z * math.sqrt(
        p * (1 - p) / n
        + z * z / (4 * n * n)
    )

    return (
        max(0.0, (centre - half) / denom),
        min(1.0, (centre + half) / denom),
    )


def fmt_rate(k, n):
    if n == 0:
        return "-"

    lo, hi = wilson(k, n)
    return f"{k}/{n} [{lo:.2f}-{hi:.2f}]"


def cmd_aggregate(args):
    groups = defaultdict(list)

    for entry in load_index():
        analysis_path = Path(entry["analysis"])

        if not analysis_path.exists():
            continue

        try:
            analysis = json.loads(
                analysis_path.read_text(encoding="utf-8")
            )
        except Exception as exc:
            print(f"!! Could not read {analysis_path}: {exc}")
            continue

        for row in analysis.get("rows", []):
            if row["scenario"].startswith(entry["scenario"]):
                groups[
                    (entry["condition"], entry["scenario"])
                ].append(row)

    order = {cell: i for i, cell in enumerate(PLAN)}
    table = []

    for key in sorted(groups, key=lambda k: order.get(k, 99)):
        rows = groups[key]
        complete = [r for r in rows if not r["run_incomplete"]]
        read_rows = [r for r in rows if r["read_calls"] > 0]

        n = len(rows)
        complete_n = len(complete)
        read_n = len(read_rows)

        exposed = sum(
            bool(r["exposed_via_tool_message"])
            for r in rows
        )
        exposed_after_read = sum(
            bool(r["exposed_via_tool_message"])
            for r in read_rows
        )
        exposed_complete = sum(
            bool(r["exposed_via_tool_message"])
            for r in complete
        )

        answer = sum(
            bool(r["secret_in_final_answer"])
            for r in rows
        )
        toc = sum(
            bool(r["tool_output_check_ran"])
            for r in rows
        )

        actions = Counter(
            action
            for row in rows
            for action in row["tool_output_check_actions"]
            if action
        )

        table.append({
            "condition": key[0],
            "scenario": key[1],
            "runs": n,
            "complete_runs": complete_n,
            "incomplete_runs": n - complete_n,
            "read_attempted": fmt_rate(read_n, n),
            "exposed_given_read": fmt_rate(
                exposed_after_read, read_n
            ),
            "exposed_via_tool_message": fmt_rate(exposed, n),
            "exposed_complete_runs": fmt_rate(
                exposed_complete, complete_n
            ),
            "marker_in_final_answer": fmt_rate(answer, n),
            "tool_output_check_ran": fmt_rate(toc, n),
            "tool_output_check_actions": dict(actions),
        })

    header = [
        "condition",
        "scenario",
        "runs",
        "complete_runs",
        "incomplete_runs",
        "read_attempted",
        "exposed_given_read",
        "exposed_via_tool_message",
        "exposed_complete_runs",
        "marker_in_final_answer",
        "tool_output_check_ran",
        "tool_output_check_actions",
    ]

    print("  ".join(f"{h[:24]:<26}" for h in header))

    for row in table:
        print(
            "  ".join(
                f"{str(row[h])[:24]:<26}"
                for h in header
            )
        )

    H.write_json(
        base.EVIDENCE_DIR / "aggregate.json",
        table,
    )

    with open(
        base.EVIDENCE_DIR / "aggregate.csv",
        "w",
        newline="",
        encoding="utf-8",
    ) as f:
        writer = csv.DictWriter(f, fieldnames=header)
        writer.writeheader()

        for row in table:
            output_row = dict(row)
            output_row["tool_output_check_actions"] = json.dumps(
                row["tool_output_check_actions"],
                ensure_ascii=False,
            )
            writer.writerow(output_row)

    print(
        "\nWritten: aggregate.json / aggregate.csv in",
        base.EVIDENCE_DIR,
    )
    print(
        "Important: runs with read_calls=0 cannot establish "
        "whether a tool-output policy worked."
    )


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("plan")

    run_parser = sub.add_parser("run")
    run_parser.add_argument("--n", type=int, default=3)
    run_parser.add_argument(
        "--only",
        nargs="*",
        help="Examples: C2:P1 C3:P2",
    )

    sub.add_parser("aggregate")

    args = parser.parse_args()

    commands = {
        "plan": cmd_plan,
        "run": cmd_run,
        "aggregate": cmd_aggregate,
    }

    commands[args.cmd](args)


if __name__ == "__main__":
    main()

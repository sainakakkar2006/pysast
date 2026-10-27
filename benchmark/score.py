"""Scores checker.py against the hand-labeled benchmark.

A finding counts as a true positive when its line number is in labels.json
for that file. Any other finding is a false positive, and any labeled line
with no finding is a false negative.
"""

import ast
import contextlib
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from checker import MyChecker  # noqa: E402


def findings_for(path):
    with open(path, "r") as f:
        tree = ast.parse(f.read())
    checker = MyChecker()
    # the checker prints every warning; keep the score output readable
    with contextlib.redirect_stdout(io.StringIO()):
        checker.visit(tree)
    return {finding["line"] for finding in checker.findings}


def score():
    with open(os.path.join(HERE, "labels.json")) as f:
        labels = json.load(f)

    rows = []
    for name, expected in labels.items():
        found = findings_for(os.path.join(HERE, name))
        expected = set(expected)
        rows.append({
            "file": name,
            "tp": len(found & expected),
            "fp": sorted(found - expected),
            "fn": sorted(expected - found),
        })
    return rows


def main():
    rows = score()
    tp = sum(row["tp"] for row in rows)
    fp = sum(len(row["fp"]) for row in rows)
    fn = sum(len(row["fn"]) for row in rows)

    for row in rows:
        print(f"{row['file']:<20} TP {row['tp']:>2}  FP {row['fp']}  FN {row['fn']}")

    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    print()
    print(f"TP {tp}  FP {fp}  FN {fn}")
    print(f"precision {precision:.0%}  recall {recall:.0%}  F1 {f1:.0%}")


if __name__ == "__main__":
    main()

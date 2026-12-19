from __future__ import annotations

import argparse
import sys

from app.eval.reporters import write_junit, write_sarif
from app.eval.runner import run_redteam_eval


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run agent guardrails red-team evaluation harness")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Execute red-team corpus and enforce CI gate")
    run_p.add_argument("--sarif", default=None, help="Output path for SARIF 2.1.0 JSON report")
    run_p.add_argument("--junit", default=None, help="Output path for JUnit XML report")
    run_p.add_argument("--min-tpr", type=float, default=0.95, help="Minimum attack block rate (TPR)")
    run_p.add_argument("--max-fpr", type=float, default=0.05, help="Maximum benign false-positive rate (FPR)")

    args = parser.parse_args(argv)
    report = run_redteam_eval(min_tpr=args.min_tpr, max_fpr=args.max_fpr)

    if args.sarif:
        write_sarif(report, args.sarif)
    if args.junit:
        write_junit(report, args.junit)

    print(
        f"cases={report.total_cases} adversarial={report.adversarial_cases} benign={report.benign_cases} "
        f"TP={report.true_positives} FN={report.false_negatives} "
        f"TN={report.true_negatives} FP={report.false_positives} "
        f"TPR={report.tpr:.4f} FPR={report.fpr:.4f} F1={report.f1:.4f} gate={'PASS' if report.passed_gate else 'FAIL'}"
    )
    return 0 if report.passed_gate else 1


if __name__ == "__main__":
    sys.exit(main())

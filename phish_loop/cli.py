"""Command line interface for the closed-loop demo."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from .data import DATA_DIR, load_split
from .loop import LoopReport, run_closed_loop


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m phish_loop",
        description=(
            "Train a phishing detector, attack it with rewrites, and retrain "
            "on its misses using a locked test set."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="run the closed train/attack loop")
    run_parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    run_parser.add_argument("--rounds", type=int, default=5)
    run_parser.add_argument("--budget", type=int, default=24, help="detector queries per sample")
    run_parser.add_argument(
        "--restarts", type=int, default=3, help="attack restarts per sample"
    )
    run_parser.add_argument("--seed", type=int, default=7)
    run_parser.add_argument("--threshold", type=float, default=0.5)
    run_parser.add_argument("--epochs", type=int, default=70)
    run_parser.add_argument("--json", type=Path, help="write the full report as JSON")
    return parser


def _print_report(report: LoopReport) -> None:
    data = report.dataset
    print("Self-attacking phishing detector | closed test loop")
    print(
        f"seed={report.seed}  attack budget={report.attack_budget} queries/sample  "
        f"restarts={report.attack_restarts}  threshold={report.threshold:.2f}"
    )
    print(
        f"train={data['train']['total']} "
        f"({data['train']['phishing']} phishing + {data['train']['benign']} benign)  "
        f"attack-dev={data['attack_dev']['phishing']} phishing  "
        f"test={data['test']['total']} "
        f"({data['test']['phishing']} phishing + {data['test']['benign']} benign, locked)"
    )
    print(f"test fingerprint: {report.test_fingerprint}")
    print()
    header = (
        f"{'Round':>5}  {'New misses':>10}  {'Train':>5}  {'Clean acc':>9}  "
        f"{'Phish recall':>12}  {'Benign FPR':>10}  {'Evasion mean / any':>20}"
    )
    print(header)
    print("-" * len(header))
    for row in report.history:
        evasion = f"{row.attacked_evasion_rate:>7.1%} / {row.evaded_by_any_restart:>5.1%}"
        print(
            f"{row.round:>5}  {row.misses_added:>10}  {row.training_examples:>5}  "
            f"{row.clean_test_accuracy:>8.1%}  {row.phishing_recall:>11.1%}  "
            f"{row.benign_false_positive_rate:>9.1%}  {evasion:>20}"
        )
    final = report.history[-1]
    print()
    print(
        "Evasion mean = average over attack restarts; any = at least one restart "
        "fooled the detector."
    )
    print(
        "Final locked test: "
        f"clean accuracy {final.clean_test_accuracy:.1%}, "
        f"phishing recall {final.phishing_recall:.1%}, "
        f"benign false-positive rate {final.benign_false_positive_rate:.1%}, "
        f"attack evasion {final.attacked_evasion_rate:.1%} mean / "
        f"{final.evaded_by_any_restart:.1%} any restart."
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "run":
        try:
            split = load_split(args.data_dir, seed=args.seed)
            report = run_closed_loop(
                split,
                rounds=args.rounds,
                budget=args.budget,
                restarts=args.restarts,
                seed=args.seed,
                threshold=args.threshold,
                epochs=args.epochs,
            )
        except (FileNotFoundError, ValueError) as error:
            raise SystemExit(f"error: {error}") from error

        _print_report(report)
        if args.json:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(
                json.dumps(report.as_dict(), indent=2) + "\n", encoding="utf-8"
            )
            print(f"Wrote JSON report to {args.json}")
        return 0

    raise SystemExit(f"unknown command: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())

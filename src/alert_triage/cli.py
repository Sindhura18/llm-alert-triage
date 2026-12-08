"""Command line: ``alert-triage classify | eval | compare | generate | train``."""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from alert_triage import classifiers, dataset, synth
from alert_triage.config import DEFAULT_CONFIG, TriageContext
from alert_triage.evaluation import evaluate, format_comparison, format_report
from alert_triage.models import Alert, Label

DEFAULT_DATASET = Path("data/eval/golden.jsonl")


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "-c",
        "--classifier",
        default="baseline",
        choices=sorted(classifiers.REGISTRY),
        help="classifier to use (default: baseline)",
    )
    p.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="estate config (TOML)")


def cmd_classify(args: argparse.Namespace) -> int:
    clf = classifiers.build(args.classifier, TriageContext.load(args.config))
    with contextlib.ExitStack() as stack:
        source = (
            sys.stdin
            if args.input == "-"
            else stack.enter_context(open(args.input, encoding="utf-8"))
        )
        for line in source:
            line = line.strip()
            if not line:
                continue
            alert = Alert.from_json(line)
            out = {"id": alert.id, **clf.classify(alert).to_dict()}
            print(json.dumps(out))
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    clf = classifiers.build(args.classifier, TriageContext.load(args.config))
    examples = dataset.load(args.dataset)
    report = evaluate(clf, examples)
    print(format_report(report, show_errors=not args.quiet))
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report.to_dict(), indent=2) + "\n")

    failures = []
    if args.min_macro_f1 is not None and report.macro_f1 < args.min_macro_f1:
        failures.append(f"macro-F1 {report.macro_f1:.2f} < {args.min_macro_f1:.2f}")
    if args.min_actionable_recall is not None:
        recall = report.per_label[Label.ACTIONABLE].recall
        if recall < args.min_actionable_recall:
            failures.append(f"actionable recall {recall:.2f} < {args.min_actionable_recall:.2f}")
    misses = len(report.dangerous_misses)
    if args.max_dangerous_misses is not None and misses > args.max_dangerous_misses:
        failures.append(f"{misses} dangerous misses > {args.max_dangerous_misses}")
    for f in failures:
        print(f"QUALITY GATE FAILED: {f}", file=sys.stderr)
    return 1 if failures else 0


def cmd_compare(args: argparse.Namespace) -> int:
    ctx = TriageContext.load(args.config)
    examples = dataset.load(args.dataset)
    reports = [evaluate(classifiers.build(name, ctx), examples) for name in args.classifiers]
    print(format_comparison(reports))
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    records = synth.generate(args.samples, seed=args.seed, label_noise=args.noise)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")
    print(f"wrote {len(records)} alerts to {args.out}")
    return 0


def _trainers() -> dict[str, Any]:
    def ml(alerts: list[Alert], labels: list[Label], ctx: TriageContext, seed: int) -> Any:
        from alert_triage.classifiers.ml import MLClassifier

        return MLClassifier.train(alerts, labels, ctx, seed=seed)

    def dl(alerts: list[Alert], labels: list[Label], ctx: TriageContext, seed: int) -> Any:
        from alert_triage.classifiers.dl import DLClassifier

        return DLClassifier.train(alerts, labels, ctx, seed=seed)

    return {"ml": ml, "dl": dl}


MODEL_FILES = {"ml": Path("models/ml.joblib"), "dl": Path("models/dl.pt")}


def cmd_train(args: argparse.Namespace) -> int:
    ctx = TriageContext.load(args.config)
    if args.train_data:
        examples = dataset.load(args.train_data)
    else:
        records = synth.generate(args.samples, seed=args.seed, label_noise=args.noise)
        examples = [dataset.LabelledAlert.from_record(r) for r in records]
    split = int(len(examples) * (1 - args.holdout))
    train, holdout = examples[:split], examples[split:]

    clf = _trainers()[args.model](
        [ex.alert for ex in train], [ex.label for ex in train], ctx, args.seed
    )
    print(f"trained {args.model} on {len(train)} alerts")
    if holdout:
        print(f"\nheld-out split ({len(holdout)} generated alerts):")
        print(format_report(evaluate(clf, holdout), show_errors=False))
    clf.save(args.out)
    print(f"\nsaved model to {args.out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="alert-triage", description=__doc__)
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("classify", help="label alerts from a JSON Lines file or stdin")
    _add_common(p)
    p.add_argument("input", nargs="?", default="-", help="alerts.json (one alert per line)")
    p.set_defaults(func=cmd_classify)

    p = sub.add_parser("eval", help="score a classifier against a labelled set")
    _add_common(p)
    p.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    p.add_argument("--json", type=Path, help="also write the report as JSON")
    p.add_argument("-q", "--quiet", action="store_true", help="don't list misclassified alerts")
    p.add_argument("--min-macro-f1", type=float, help="fail if macro-F1 is below this")
    p.add_argument(
        "--min-actionable-recall", type=float, help="fail if actionable recall is below this"
    )
    p.add_argument(
        "--max-dangerous-misses", type=int, help="fail if more actionable alerts become benign"
    )
    p.set_defaults(func=cmd_eval)

    p = sub.add_parser("compare", help="score several classifiers side by side")
    p.add_argument(
        "classifiers", nargs="+", choices=sorted(classifiers.REGISTRY), metavar="CLASSIFIER"
    )
    p.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    p.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser("generate", help="write labelled synthetic alerts for training")
    p.add_argument("--samples", type=int, default=5000)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--noise", type=float, default=0.0, help="fraction of labels to flip")
    p.add_argument("--out", type=Path, default=Path("data/train/generated.jsonl"))
    p.set_defaults(func=cmd_generate)

    p = sub.add_parser("train", help="train a learned classifier and save it")
    p.add_argument("model", choices=sorted(MODEL_FILES))
    p.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    p.add_argument("--train-data", type=Path, help="labelled JSON Lines (default: generate)")
    p.add_argument("--samples", type=int, default=5000, help="alerts to generate")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--noise", type=float, default=0.03, help="fraction of labels to flip")
    p.add_argument("--holdout", type=float, default=0.2, help="fraction held out for scoring")
    p.add_argument(
        "--out", type=Path, help="where to save (default: models/ml.joblib or models/dl.pt)"
    )
    p.set_defaults(func=cmd_train)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "train" and args.out is None:
        args.out = MODEL_FILES[args.model]
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

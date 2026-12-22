"""Command line: ``alert-triage classify | watch | serve | eval | incidents | compare | generate |
train``."""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import random
import signal
import sys
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any

from alert_triage import classifiers, dataset, synth
from alert_triage.config import DEFAULT_CONFIG, TriageContext
from alert_triage.evaluation import evaluate, format_comparison, format_report
from alert_triage.incidents import IncidentTracker, format_incident_report, score_incidents
from alert_triage.models import Alert, Label
from alert_triage.service import Triage, feed, follow, make_server, watch

DEFAULT_DATASET = Path("data/eval/golden.jsonl")


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "-c",
        "--classifier",
        default=os.environ.get("TRIAGE_CLASSIFIER", "baseline"),
        choices=sorted(classifiers.REGISTRY),
        help="classifier to use (default: $TRIAGE_CLASSIFIER or baseline)",
    )
    p.add_argument(
        "--config",
        type=Path,
        default=Path(os.environ.get("TRIAGE_CONFIG", DEFAULT_CONFIG)),
        help="estate config (TOML)",
    )


def _add_incident_options(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--no-incidents",
        action="store_true",
        default=os.environ.get("TRIAGE_INCIDENTS", "").lower() in ("0", "off", "no", "false"),
        help="don't group alerts into incidents (or set TRIAGE_INCIDENTS=off)",
    )
    p.add_argument(
        "--incident-gap", type=float, default=30, help="minutes of quiet that close an incident"
    )
    p.add_argument(
        "--incident-max-span",
        type=float,
        default=60,
        help="minutes after which a quiet (not escalated) incident is closed",
    )


def _tracker(args: argparse.Namespace) -> IncidentTracker | None:
    if args.no_incidents:
        return None
    return IncidentTracker(
        gap=timedelta(minutes=args.incident_gap),
        max_span=timedelta(minutes=args.incident_max_span),
    )


def cmd_classify(args: argparse.Namespace) -> int:
    triage = Triage(
        classifiers.build(args.classifier, TriageContext.load(args.config)),
        incidents=_tracker(args),
    )
    with contextlib.ExitStack() as stack:
        source = (
            sys.stdin
            if args.input == "-"
            else stack.enter_context(open(args.input, encoding="utf-8"))
        )
        stats = watch(triage, iter(source), sys.stdout)
    if stats["skipped_invalid"]:
        print(f"skipped {stats['skipped_invalid']} invalid lines", file=sys.stderr)
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    triage = Triage(
        classifiers.build(args.classifier, TriageContext.load(args.config)),
        include_alert=args.include_alert,
        incidents=_tracker(args),
    )
    stopping = False

    def stop(*_: Any) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    lines = follow(args.alerts, from_start=args.from_start, stop=lambda: stopping)
    with contextlib.ExitStack() as stack:
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            out = stack.enter_context(args.out.open("a", encoding="utf-8"))
        else:
            out = sys.stdout
        print(
            f"watching {args.alerts} with {triage.classifier.name}"
            f" -> {args.out or 'stdout'} (Ctrl-C to stop)",
            file=sys.stderr,
        )
        stats = watch(triage, lines, out, min_level=args.min_level)
    print(f"stopped: {dict(stats)}", file=sys.stderr)
    return 0


def cmd_feed(args: argparse.Namespace) -> int:
    stopping = False

    def stop(*_: Any) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    colour = sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR"))
    print(f"live verdicts from {args.alerts} (Ctrl-C to stop)", file=sys.stderr, flush=True)
    lines = follow(args.alerts, from_start=args.from_start, stop=lambda: stopping)
    feed(lines, sys.stdout, show_alerts=args.all, colour=colour)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    triage = Triage(
        classifiers.build(args.classifier, TriageContext.load(args.config)),
        incidents=_tracker(args),
    )
    token = os.environ.get("TRIAGE_API_TOKEN") or None
    server = make_server(triage, args.host, args.port, token)
    signal.signal(signal.SIGTERM, lambda *_: server.shutdown())
    print(
        f"serving {triage.classifier.name} on http://{args.host}:{server.server_port}"
        f" (auth {'on' if token else 'off'})",
        file=sys.stderr,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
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
    if args.min_attacks_caught is not None and report.attacks_caught < args.min_attacks_caught:
        failures.append(
            f"attacks caught {report.attacks_caught:.2f} < {args.min_attacks_caught:.2f}"
        )
    if args.min_noise_closed is not None and report.noise_closed < args.min_noise_closed:
        failures.append(f"noise closed {report.noise_closed:.2f} < {args.min_noise_closed:.2f}")
    misses = len(report.dangerous_misses)
    if args.max_dangerous_misses is not None and misses > args.max_dangerous_misses:
        failures.append(f"{misses} dangerous misses > {args.max_dangerous_misses}")
    for f in failures:
        print(f"QUALITY GATE FAILED: {f}", file=sys.stderr)
    return 1 if failures else 0


def cmd_incidents(args: argparse.Namespace) -> int:
    clf = classifiers.build(args.classifier, TriageContext.load(args.config))
    examples = dataset.load(args.dataset)
    y_pred = [v.label for v in clf.classify_batch([ex.alert for ex in examples])]
    report = score_incidents(
        clf.name,
        examples,
        y_pred,
        gap=timedelta(minutes=args.gap),
        max_span=timedelta(minutes=args.max_span),
    )
    print(format_incident_report(report))
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report.to_dict(), indent=2) + "\n")

    failures = []
    if args.min_caught is not None and report.caught < args.min_caught:
        failures.append(f"attack incidents caught {report.caught:.3f} < {args.min_caught:.3f}")
    if args.max_tickets is not None and report.tickets > args.max_tickets:
        failures.append(f"{report.tickets} tickets > {args.max_tickets}")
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
    examples = [ex for path in args.train_data or () for ex in dataset.load(path)]
    if not args.train_data or args.add_generated:
        records = synth.generate(args.samples, seed=args.seed, label_noise=args.noise)
        examples += [dataset.LabelledAlert.from_record(r) for r in records]
    if args.train_data:
        # Files may be sorted by source; the held-out split is the tail.
        random.Random(args.seed).shuffle(examples)
    split = int(len(examples) * (1 - args.holdout))
    train, holdout = examples[:split], examples[split:]

    clf = _trainers()[args.model](
        [ex.alert for ex in train], [ex.label for ex in train], ctx, args.seed
    )
    print(f"trained {args.model} on {len(train)} alerts")
    if holdout:
        print(f"\nheld-out split ({len(holdout)} alerts):")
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
    _add_incident_options(p)
    p.set_defaults(func=cmd_classify)

    p = sub.add_parser("watch", help="follow a Wazuh alerts.json and triage new alerts")
    _add_common(p)
    p.add_argument(
        "alerts",
        nargs="?",
        type=Path,
        default=Path("/var/ossec/logs/alerts/alerts.json"),
        help="alerts file (default: /var/ossec/logs/alerts/alerts.json)",
    )
    p.add_argument("-o", "--out", type=Path, help="append results here (default: stdout)")
    p.add_argument("--from-start", action="store_true", help="also triage existing alerts")
    p.add_argument("--min-level", type=int, default=0, help="ignore alerts below this level")
    p.add_argument("--include-alert", action="store_true", help="copy the full alert into output")
    _add_incident_options(p)
    p.set_defaults(func=cmd_watch)

    p = sub.add_parser("feed", help="print triage verdicts from alerts.json as they happen")
    p.add_argument(
        "alerts",
        nargs="?",
        type=Path,
        default=Path("/var/ossec/logs/alerts/alerts.json"),
        help="alerts file (default: /var/ossec/logs/alerts/alerts.json)",
    )
    p.add_argument("--all", action="store_true", help="also show the alerts being triaged")
    p.add_argument("--from-start", action="store_true", help="replay what is already in the file")
    p.set_defaults(func=cmd_feed)

    p = sub.add_parser("serve", help="HTTP API: POST /v1/classify, GET /healthz, /metrics")
    _add_common(p)
    p.add_argument("--host", default=os.environ.get("TRIAGE_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.environ.get("TRIAGE_PORT", "8080")))
    _add_incident_options(p)
    p.set_defaults(func=cmd_serve)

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
    p.add_argument(
        "--min-attacks-caught",
        type=float,
        help="fail if a smaller (weighted) share of actionable alerts reaches an analyst",
    )
    p.add_argument(
        "--min-noise-closed",
        type=float,
        help="fail if a smaller (weighted) share of benign alerts is closed",
    )
    p.set_defaults(func=cmd_eval)

    p = sub.add_parser(
        "incidents", help="group a labelled alert stream into incidents and score the tickets"
    )
    _add_common(p)
    p.add_argument(
        "--dataset", type=Path, required=True, help="every alert, unsampled (.jsonl or .jsonl.gz)"
    )
    p.add_argument("--gap", type=float, default=30, help="minutes of quiet that close an incident")
    p.add_argument(
        "--max-span",
        type=float,
        default=60,
        help="minutes after which a quiet (not escalated) incident is closed",
    )
    p.add_argument("--json", type=Path, help="also write the report as JSON")
    p.add_argument("--min-caught", type=float, help="fail if fewer attack incidents are caught")
    p.add_argument("--max-tickets", type=int, help="fail if more incidents reach an analyst")
    p.set_defaults(func=cmd_incidents)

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
    p.add_argument(
        "--train-data",
        type=Path,
        nargs="+",
        help="labelled JSON Lines files (default: generate)",
    )
    p.add_argument(
        "--add-generated", action="store_true", help="with --train-data, also add generated alerts"
    )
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

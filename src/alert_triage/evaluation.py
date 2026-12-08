"""Score a classifier against a labelled set.

Reports per-label precision, recall, F1 and support, overall accuracy and
macro-F1, a confusion matrix, and the number of *dangerous misses*:
actionable alerts the classifier would have closed as benign. In a SOC that
last number matters more than any average.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from alert_triage.classifiers.base import Classifier
from alert_triage.dataset import LabelledAlert
from alert_triage.models import Label, Verdict

LABELS: tuple[Label, ...] = tuple(Label)


@dataclass(frozen=True)
class LabelMetrics:
    precision: float
    recall: float
    f1: float
    support: int


@dataclass
class EvalReport:
    classifier: str
    total: int
    accuracy: float
    macro_f1: float
    per_label: dict[Label, LabelMetrics]
    # confusion[true][predicted] = count
    confusion: dict[Label, dict[Label, int]]
    dangerous_misses: list[str]
    mean_latency_ms: float
    errors: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "classifier": self.classifier,
            "total": self.total,
            "accuracy": round(self.accuracy, 4),
            "macro_f1": round(self.macro_f1, 4),
            "per_label": {
                label.value: {
                    "precision": round(m.precision, 4),
                    "recall": round(m.recall, 4),
                    "f1": round(m.f1, 4),
                    "support": m.support,
                }
                for label, m in self.per_label.items()
            },
            "confusion": {
                t.value: {p.value: n for p, n in row.items()} for t, row in self.confusion.items()
            },
            "dangerous_misses": self.dangerous_misses,
            "mean_latency_ms": round(self.mean_latency_ms, 3),
            "errors": self.errors,
        }


def _safe_div(num: float, den: float) -> float:
    return num / den if den else 0.0


def score(
    y_true: Sequence[Label], y_pred: Sequence[Label]
) -> tuple[dict[Label, LabelMetrics], dict[Label, dict[Label, int]], float, float]:
    """Pure metric computation, independent of any classifier."""
    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred differ in length")
    confusion = {t: {p: 0 for p in LABELS} for t in LABELS}
    for t, p in zip(y_true, y_pred, strict=True):
        confusion[t][p] += 1

    per_label: dict[Label, LabelMetrics] = {}
    for label in LABELS:
        tp = confusion[label][label]
        fp = sum(confusion[t][label] for t in LABELS if t is not label)
        fn = sum(confusion[label][p] for p in LABELS if p is not label)
        precision = _safe_div(tp, tp + fp)
        recall = _safe_div(tp, tp + fn)
        f1 = _safe_div(2 * precision * recall, precision + recall)
        per_label[label] = LabelMetrics(precision, recall, f1, tp + fn)

    accuracy = _safe_div(sum(confusion[label][label] for label in LABELS), len(y_true))
    present = [m for m in per_label.values() if m.support]
    macro_f1 = _safe_div(sum(m.f1 for m in present), len(present))
    return per_label, confusion, accuracy, macro_f1


def evaluate(classifier: Classifier, examples: Sequence[LabelledAlert]) -> EvalReport:
    started = time.perf_counter()
    predictions: list[Verdict] = classifier.classify_batch([ex.alert for ex in examples])
    elapsed = time.perf_counter() - started

    y_true = [ex.label for ex in examples]
    y_pred = [v.label for v in predictions]
    per_label, confusion, accuracy, macro_f1 = score(y_true, y_pred)

    errors = [
        {
            "id": ex.id,
            "expected": ex.label.value,
            "predicted": v.label.value,
            "reason": v.reason,
            "by": v.classifier,
        }
        for ex, v in zip(examples, predictions, strict=True)
        if v.label is not ex.label
    ]
    dangerous = [
        ex.id
        for ex, v in zip(examples, predictions, strict=True)
        if ex.label is Label.ACTIONABLE and v.label is Label.BENIGN
    ]
    return EvalReport(
        classifier=classifier.name,
        total=len(examples),
        accuracy=accuracy,
        macro_f1=macro_f1,
        per_label=per_label,
        confusion=confusion,
        dangerous_misses=dangerous,
        mean_latency_ms=_safe_div(elapsed * 1000, len(examples)),
        errors=errors,
    )


def format_report(report: EvalReport, show_errors: bool = True) -> str:
    width = max(len(label.value) for label in LABELS) + 2
    lines = [
        f"classifier: {report.classifier}    alerts: {report.total}",
        "",
        f"{'label':<{width}}{'precision':>10}{'recall':>10}{'f1':>10}{'support':>10}",
    ]
    for label, m in report.per_label.items():
        lines.append(
            f"{label.value:<{width}}{m.precision:>10.2f}{m.recall:>10.2f}{m.f1:>10.2f}{m.support:>10}"
        )
    lines += [
        "",
        f"accuracy: {report.accuracy:.2f}    macro-F1: {report.macro_f1:.2f}    "
        f"mean latency: {report.mean_latency_ms:.2f} ms",
        f"dangerous misses (actionable -> benign): {len(report.dangerous_misses)}"
        + (f"  {', '.join(report.dangerous_misses)}" if report.dangerous_misses else ""),
        "",
        "confusion matrix (rows = true, columns = predicted)",
        f"{'':<{width}}" + "".join(f"{label.value:>{width}}" for label in LABELS),
    ]
    for t in LABELS:
        lines.append(
            f"{t.value:<{width}}" + "".join(f"{report.confusion[t][p]:>{width}}" for p in LABELS)
        )
    if show_errors and report.errors:
        lines += ["", "misclassified:"]
        for e in report.errors:
            lines.append(
                f"  {e['id']}: expected {e['expected']}, got {e['predicted']} ({e['reason']})"
            )
    return "\n".join(lines)


def format_comparison(reports: Sequence[EvalReport]) -> str:
    """One row per classifier, for choosing between them."""
    header = (
        f"{'classifier':<12}{'accuracy':>10}{'macro-F1':>10}{'act. recall':>13}"
        f"{'dangerous':>11}{'ms/alert':>10}"
    )
    lines = [header, "-" * len(header)]
    for r in reports:
        lines.append(
            f"{r.classifier:<12}{r.accuracy:>10.2f}{r.macro_f1:>10.2f}"
            f"{r.per_label[Label.ACTIONABLE].recall:>13.2f}{len(r.dangerous_misses):>11}"
            f"{r.mean_latency_ms:>10.2f}"
        )
    return "\n".join(lines)

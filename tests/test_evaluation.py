import pytest

from alert_triage.classifiers.base import Classifier
from alert_triage.dataset import LabelledAlert
from alert_triage.evaluation import evaluate, format_report, score
from alert_triage.models import Alert, Label, Verdict

A, B, N = Label.ACTIONABLE, Label.BENIGN, Label.NEEDS_CONTEXT


def test_score_known_values():
    y_true = [A, A, A, B, B, N]
    y_pred = [A, A, B, B, N, N]
    per_label, confusion, accuracy, macro_f1 = score(y_true, y_pred)

    assert confusion[A] == {A: 2, B: 1, N: 0}
    assert confusion[B] == {A: 0, B: 1, N: 1}
    assert per_label[A].precision == 1.0
    assert per_label[A].recall == pytest.approx(2 / 3)
    assert per_label[B].precision == 0.5
    assert per_label[B].recall == 0.5
    assert per_label[N].precision == 0.5
    assert per_label[N].recall == 1.0
    assert accuracy == pytest.approx(4 / 6)
    expected_f1 = [0.8, 0.5, 2 / 3]
    assert macro_f1 == pytest.approx(sum(expected_f1) / 3)


def test_score_ignores_absent_labels_in_macro_f1():
    per_label, _, accuracy, macro_f1 = score([A, A], [A, A])
    assert per_label[B].support == 0
    assert accuracy == 1.0
    assert macro_f1 == 1.0


def test_score_length_mismatch():
    with pytest.raises(ValueError):
        score([A], [])


class Always(Classifier):
    def __init__(self, label):
        self.label = label
        self.name = f"always-{label.value}"

    def classify(self, alert):
        return Verdict(self.label, "constant", 1.0, self.name)


def examples(*labels):
    return [
        LabelledAlert(f"x{i}", lab, "", Alert(id=str(i), rule_id="1", level=1, description=""))
        for i, lab in enumerate(labels)
    ]


def test_dangerous_misses_are_actionable_called_benign():
    report = evaluate(Always(B), examples(A, B, N, A))
    assert report.dangerous_misses == ["x0", "x3"]
    assert len(report.errors) == 3


def test_report_formats_and_serialises():
    report = evaluate(Always(A), examples(A, B))
    text = format_report(report)
    assert "confusion matrix" in text
    assert "x1: expected benign, got actionable" in text
    data = report.to_dict()
    assert data["confusion"]["benign"]["actionable"] == 1
    assert data["per_label"]["actionable"]["precision"] == 0.5


def test_triage_view_is_weighted_by_volume():
    exs = examples(A, A, B, B)
    exs[0] = LabelledAlert("big", A, "", exs[0].alert, weight=9.0)

    class FirstOnly(Classifier):
        name = "first-only"

        def classify(self, alert):
            return Verdict(A if alert.id == "0" else B, "x", 1.0, self.name)

    report = evaluate(FirstOnly(), exs)
    assert report.attacks_caught == pytest.approx(0.9)  # 9 of 10 actionable alerts
    assert report.noise_closed == 1.0
    assert report.to_analyst == pytest.approx(9 / 12)
    assert report.volume == 12
    assert report.dangerous_misses == ["x1"]


def test_needs_context_counts_as_sent_to_an_analyst():
    report = evaluate(Always(N), examples(A, B))
    assert report.attacks_caught == 1.0
    assert report.noise_closed == 0.0
    assert "sent to an analyst 100% of 2 alerts" in format_report(report)

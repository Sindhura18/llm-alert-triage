import pytest

from alert_triage.classifiers.base import Classifier
from alert_triage.classifiers.cascade import CascadeClassifier
from alert_triage.models import Alert, Label, Verdict

ALERT = Alert(id="1", rule_id="1", level=5, description="")


class Fixed(Classifier):
    def __init__(self, label, confidence):
        self.verdict = Verdict(label, "fixed", confidence, "fixed")
        self.calls = 0

    def classify(self, alert):
        self.calls += 1
        return self.verdict


def test_confident_first_stage_short_circuits():
    first, second = Fixed(Label.BENIGN, 0.9), Fixed(Label.ACTIONABLE, 0.9)
    v = CascadeClassifier([(first, 0.7), (second, 0.0)]).classify(ALERT)
    assert v.label is Label.BENIGN
    assert second.calls == 0


def test_unsure_first_stage_escalates():
    first, second = Fixed(Label.BENIGN, 0.5), Fixed(Label.ACTIONABLE, 0.9)
    v = CascadeClassifier([(first, 0.7), (second, 0.0)]).classify(ALERT)
    assert v.label is Label.ACTIONABLE


def test_needs_context_always_escalates():
    first, second = Fixed(Label.NEEDS_CONTEXT, 1.0), Fixed(Label.BENIGN, 0.4)
    v = CascadeClassifier([(first, 0.0), (second, 0.0)]).classify(ALERT)
    assert v.label is Label.BENIGN


def test_last_verdict_returned_when_nobody_is_sure():
    stages = [(Fixed(Label.BENIGN, 0.1), 0.9), (Fixed(Label.ACTIONABLE, 0.2), 0.9)]
    assert CascadeClassifier(stages).classify(ALERT).label is Label.ACTIONABLE


def test_empty_cascade_rejected():
    with pytest.raises(ValueError):
        CascadeClassifier([])

"""Chain classifiers from cheap to expensive.

Each stage answers only when it is confident enough; otherwise the alert goes
to the next stage. A typical chain is ``baseline -> ml -> llm``: obvious
alerts never cost a model call, and only the hard ones reach the LLM.
"""

from __future__ import annotations

from collections.abc import Sequence

from alert_triage.classifiers.base import Classifier
from alert_triage.models import Alert, Label, Verdict


class CascadeClassifier(Classifier):
    name = "cascade"

    def __init__(self, stages: Sequence[tuple[Classifier, float]]) -> None:
        """``stages`` is a list of (classifier, minimum confidence to accept)."""
        if not stages:
            raise ValueError("cascade needs at least one stage")
        self.stages = list(stages)

    def classify(self, alert: Alert) -> Verdict:
        verdict: Verdict | None = None
        for classifier, threshold in self.stages:
            verdict = classifier.classify(alert)
            # A confident needs-context is still a reason to ask the next stage.
            if verdict.confidence >= threshold and verdict.label is not Label.NEEDS_CONTEXT:
                return verdict
        assert verdict is not None
        return verdict

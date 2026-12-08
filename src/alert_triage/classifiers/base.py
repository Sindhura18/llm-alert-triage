"""The interface every classifier implements."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence

from alert_triage.models import Alert, Verdict


class Classifier(ABC):
    """Labels alerts. Implementations must be safe to call repeatedly."""

    #: Short identifier used on the command line and in reports.
    name: str = "base"

    @abstractmethod
    def classify(self, alert: Alert) -> Verdict:
        """Return a verdict for one alert."""

    def classify_batch(self, alerts: Sequence[Alert]) -> list[Verdict]:
        """Classify many alerts. Override when a backend supports batching."""
        return [self.classify(alert) for alert in alerts]

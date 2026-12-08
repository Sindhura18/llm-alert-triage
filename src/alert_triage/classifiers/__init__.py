"""Classifier implementations and a small registry to build them by name."""

from __future__ import annotations

from collections.abc import Callable

from alert_triage.classifiers.base import Classifier
from alert_triage.classifiers.cascade import CascadeClassifier
from alert_triage.classifiers.llm import LLMClassifier, LLMSettings
from alert_triage.classifiers.rules import RuleBasedClassifier
from alert_triage.config import TriageContext

Factory = Callable[[TriageContext], Classifier]


def _ml(ctx: TriageContext) -> Classifier:
    # Imported lazily so the core package works without scikit-learn.
    from alert_triage.classifiers.ml import MLClassifier

    return MLClassifier.load(context=ctx)


def _dl(ctx: TriageContext) -> Classifier:
    from alert_triage.classifiers.dl import DLClassifier

    return DLClassifier.load(context=ctx)


REGISTRY: dict[str, Factory] = {
    "baseline": lambda ctx: RuleBasedClassifier(ctx),
    "ml": _ml,
    "dl": _dl,
    "llm": lambda ctx: LLMClassifier(LLMSettings.from_env(), ctx),
    "cascade": lambda ctx: CascadeClassifier(
        [(RuleBasedClassifier(ctx), 0.7), (LLMClassifier(LLMSettings.from_env(), ctx), 0.0)]
    ),
}


def build(name: str, context: TriageContext | None = None) -> Classifier:
    try:
        factory = REGISTRY[name]
    except KeyError as exc:
        raise ValueError(f"unknown classifier {name!r}; choose from {sorted(REGISTRY)}") from exc
    return factory(context or TriageContext())


__all__ = [
    "REGISTRY",
    "CascadeClassifier",
    "Classifier",
    "LLMClassifier",
    "LLMSettings",
    "RuleBasedClassifier",
    "build",
]

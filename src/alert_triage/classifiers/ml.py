"""Classical ML classifier: TF-IDF over feature tokens + logistic regression.

Fast, small, and explainable: each verdict's reason lists the tokens that
pushed the model hardest towards the chosen label.

Requires the ``ml`` extra (``pip install -e ".[ml]"``).
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from alert_triage.classifiers.base import Classifier
from alert_triage.config import TriageContext
from alert_triage.features import to_document
from alert_triage.models import Alert, Label, Verdict

DEFAULT_MODEL_PATH = Path("models/ml.joblib")
FORMAT_VERSION = 1


def _require_sklearn() -> None:
    try:
        import sklearn  # noqa: F401
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise ImportError('the ml classifier needs scikit-learn: pip install -e ".[ml]"') from exc


class MLClassifier(Classifier):
    name = "ml"

    def __init__(self, pipeline: Any, context: TriageContext | None = None) -> None:
        self.pipeline = pipeline
        self.context = context or TriageContext()
        self._labels = [Label(c) for c in pipeline.classes_]

    # -- training and persistence ------------------------------------------

    @classmethod
    def train(
        cls,
        alerts: Sequence[Alert],
        labels: Sequence[Label],
        context: TriageContext | None = None,
        seed: int = 0,
    ) -> MLClassifier:
        _require_sklearn()
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import Pipeline

        ctx = context or TriageContext()
        pipeline = Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        token_pattern=r"\S+",
                        lowercase=False,
                        ngram_range=(1, 2),
                        min_df=2,
                        sublinear_tf=True,
                    ),
                ),
                (
                    "clf",
                    LogisticRegression(
                        max_iter=2000, C=4.0, class_weight="balanced", random_state=seed
                    ),
                ),
            ]
        )
        pipeline.fit([to_document(a, ctx) for a in alerts], [lab.value for lab in labels])
        return cls(pipeline, ctx)

    def save(self, path: Path | str) -> None:
        import joblib

        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"format": FORMAT_VERSION, "pipeline": self.pipeline}, path)

    @classmethod
    def load(
        cls, path: Path | str | None = None, context: TriageContext | None = None
    ) -> MLClassifier:
        """Load a model saved by :meth:`save`.

        joblib files are pickles: only load models you trained yourself.
        """
        _require_sklearn()
        import joblib

        if path is None:
            path = os.environ.get("TRIAGE_ML_MODEL") or DEFAULT_MODEL_PATH
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"{path} not found; train one with: alert-triage train ml")
        bundle = joblib.load(path)
        if bundle.get("format") != FORMAT_VERSION:
            raise ValueError(f"{path} has format {bundle.get('format')}, expected {FORMAT_VERSION}")
        return cls(bundle["pipeline"], context)

    # -- inference ------------------------------------------------------------

    def classify(self, alert: Alert) -> Verdict:
        return self.classify_batch([alert])[0]

    def classify_batch(self, alerts: Sequence[Alert]) -> list[Verdict]:
        docs = [to_document(a, self.context) for a in alerts]
        if not docs:
            return []
        probs = self.pipeline.predict_proba(docs)
        matrix = self.pipeline.named_steps["tfidf"].transform(docs)
        return [self._verdict(row_probs, matrix[i]) for i, row_probs in enumerate(probs)]

    def _verdict(self, probs: Any, features: Any) -> Verdict:
        best = int(probs.argmax())
        label = self._labels[best]
        return Verdict(
            label,
            f"top signals: {', '.join(self.explain(features, best))}",
            float(probs[best]),
            self.name,
        )

    def explain(self, features: Any, class_index: int, k: int = 3) -> list[str]:
        """Tokens contributing most to ``class_index`` for one TF-IDF row."""
        clf = self.pipeline.named_steps["clf"]
        names = self.pipeline.named_steps["tfidf"].get_feature_names_out()
        coef = clf.coef_[class_index] if len(clf.coef_) > 1 else clf.coef_[0]
        if len(clf.coef_) == 1 and class_index == 0:
            # Two classes: scikit-learn keeps one row of weights, for the second.
            coef = -coef
        row = features.tocoo()
        contributions = sorted(
            ((value * coef[col], names[col]) for col, value in zip(row.col, row.data, strict=True)),
            reverse=True,
        )
        return [name for score, name in contributions[:k] if score > 0] or ["none"]

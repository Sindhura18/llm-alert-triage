import pytest

pytest.importorskip("sklearn")

from alert_triage import synth
from alert_triage.classifiers.ml import MLClassifier
from alert_triage.dataset import LabelledAlert
from alert_triage.evaluation import evaluate


@pytest.fixture(scope="module")
def trained():
    from conftest import CONFIG

    from alert_triage.config import TriageContext

    examples = [LabelledAlert.from_record(r) for r in synth.generate(2000, seed=11)]
    return MLClassifier.train(
        [e.alert for e in examples], [e.label for e in examples], TriageContext.load(CONFIG)
    )


def test_beats_baseline_on_golden_set(trained, golden):
    report = evaluate(trained, golden)
    assert report.macro_f1 >= 0.80
    assert report.dangerous_misses == []


def test_verdicts_explain_themselves(trained, golden):
    v = trained.classify(golden[0].alert)
    assert v.classifier == "ml"
    assert v.reason.startswith("top signals: ")
    assert 0.0 <= v.confidence <= 1.0


def test_batch_matches_single(trained, golden):
    alerts = [ex.alert for ex in golden[:5]]
    assert [v.label for v in trained.classify_batch(alerts)] == [
        trained.classify(a).label for a in alerts
    ]
    assert trained.classify_batch([]) == []


def test_save_and_load_round_trip(trained, golden, tmp_path):
    path = tmp_path / "m.joblib"
    trained.save(path)
    loaded = MLClassifier.load(path, trained.context)
    alert = golden[3].alert
    assert loaded.classify(alert) == trained.classify(alert)


def test_load_missing_model_explains_how_to_train(tmp_path):
    with pytest.raises(FileNotFoundError, match="alert-triage train ml"):
        MLClassifier.load(tmp_path / "missing.joblib")


def test_load_rejects_unknown_format(tmp_path):
    import joblib

    path = tmp_path / "old.joblib"
    joblib.dump({"format": 0, "pipeline": None}, path)
    with pytest.raises(ValueError, match="format"):
        MLClassifier.load(path)


def test_two_label_training_data_explains_both_labels(golden):
    from alert_triage.models import Label

    pairs = [e for e in golden if e.label is not Label.NEEDS_CONTEXT] * 2
    clf = MLClassifier.train([e.alert for e in pairs], [e.label for e in pairs])
    verdicts = clf.classify_batch([e.alert for e in pairs])
    assert {v.label for v in verdicts} == {Label.ACTIONABLE, Label.BENIGN}
    assert all(v.reason != "top signals: none" for v in verdicts)

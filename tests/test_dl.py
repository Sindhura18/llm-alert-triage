import pytest

pytest.importorskip("torch")

from alert_triage import synth
from alert_triage.classifiers.dl import DLClassifier, DLConfig
from alert_triage.dataset import LabelledAlert
from alert_triage.evaluation import evaluate


@pytest.fixture(scope="module")
def trained():
    from conftest import CONFIG

    from alert_triage.config import TriageContext

    examples = [LabelledAlert.from_record(r) for r in synth.generate(2000, seed=11)]
    return DLClassifier.train(
        [e.alert for e in examples],
        [e.label for e in examples],
        TriageContext.load(CONFIG),
        seed=0,
        config=DLConfig(epochs=6),
    )


def test_no_dangerous_misses_on_golden_set(trained, golden):
    # macro-F1 varies a lot with the training seed on 30 alerts (see README),
    # so only a loose floor is asserted; no dangerous misses is the hard line.
    report = evaluate(trained, golden)
    assert report.macro_f1 >= 0.60
    assert report.dangerous_misses == []


def test_verdicts_explain_themselves(trained, golden):
    v = trained.classify(golden[0].alert)
    assert v.classifier == "dl"
    assert v.reason.startswith("top signals: ")
    assert 0.0 <= v.confidence <= 1.0


def test_training_is_reproducible(golden):
    examples = [LabelledAlert.from_record(r) for r in synth.generate(300, seed=2)]
    args = ([e.alert for e in examples], [e.label for e in examples])
    cfg = DLConfig(epochs=1)
    a = DLClassifier.train(*args, seed=5, config=cfg)
    b = DLClassifier.train(*args, seed=5, config=cfg)
    alerts = [ex.alert for ex in golden]
    assert [v.confidence for v in a.classify_batch(alerts)] == pytest.approx(
        [v.confidence for v in b.classify_batch(alerts)]
    )


def test_unknown_tokens_do_not_crash(trained):
    from alert_triage.models import Alert

    alert = Alert(id="x", rule_id="999999", level=4, description="never seen zzqx")
    assert trained.classify(alert).label is not None
    assert trained.classify_batch([]) == []


def test_save_and_load_round_trip(trained, golden, tmp_path):
    path = tmp_path / "m.pt"
    trained.save(path)
    loaded = DLClassifier.load(path, trained.context)
    alert = golden[3].alert
    assert loaded.classify(alert).label is trained.classify(alert).label
    assert loaded.classify(alert).confidence == pytest.approx(trained.classify(alert).confidence)


def test_load_missing_model_explains_how_to_train(tmp_path):
    with pytest.raises(FileNotFoundError, match="alert-triage train dl"):
        DLClassifier.load(tmp_path / "missing.pt")


def test_load_rejects_unknown_format(tmp_path):
    import torch

    path = tmp_path / "old.pt"
    torch.save({"format": 0}, path)
    with pytest.raises(ValueError, match="format"):
        DLClassifier.load(path)

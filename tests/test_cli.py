import io
import json

import pytest
from conftest import CONFIG, GOLDEN

from alert_triage.cli import main


def test_eval_prints_metrics_and_writes_json(tmp_path, capsys):
    out = tmp_path / "report.json"
    code = main(["eval", "--dataset", str(GOLDEN), "--config", str(CONFIG), "--json", str(out)])
    assert code == 0
    text = capsys.readouterr().out
    assert "macro-F1" in text and "confusion matrix" in text
    report = json.loads(out.read_text())
    assert report["classifier"] == "baseline"
    assert report["total"] == 30


def test_quality_gate_fails_build(capsys):
    code = main(
        ["eval", "-q", "--dataset", str(GOLDEN), "--config", str(CONFIG), "--min-macro-f1", "0.99"]
    )
    assert code == 1
    assert "QUALITY GATE FAILED" in capsys.readouterr().err


def test_quality_gate_on_dangerous_misses(capsys):
    args = ["eval", "-q", "--dataset", str(GOLDEN), "--config", str(CONFIG)]
    assert main([*args, "--max-dangerous-misses", "0"]) == 1
    assert main([*args, "--max-dangerous-misses", "1", "--min-actionable-recall", "0.8"]) == 0


def test_classify_reads_stdin(monkeypatch, capsys, ssh_success_doc):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(ssh_success_doc) + "\n\n"))
    assert main(["classify", "--config", str(CONFIG)]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 1
    result = json.loads(lines[0])
    assert result["alert"]["id"] == "1764666105.1"
    assert result["triage"]["label"] in {"actionable", "benign", "needs-context"}


def test_unknown_classifier_rejected():
    with pytest.raises(SystemExit):
        main(["eval", "-c", "nope"])


def test_generate_writes_jsonl(tmp_path, capsys):
    out = tmp_path / "gen.jsonl"
    assert main(["generate", "--samples", "20", "--seed", "1", "--out", str(out)]) == 0
    assert len(out.read_text().splitlines()) == 20


def test_train_dl_default_path_is_pt(tmp_path, monkeypatch, capsys):
    pytest.importorskip("torch")
    monkeypatch.chdir(tmp_path)
    args = ["train", "dl", "--samples", "200", "--holdout", "0", "--config", str(CONFIG)]
    assert main(args) == 0
    assert (tmp_path / "models" / "dl.pt").exists()


def test_train_then_compare(tmp_path, capsys, monkeypatch):
    pytest.importorskip("sklearn")
    model = tmp_path / "ml.joblib"
    args = ["train", "ml", "--samples", "800", "--config", str(CONFIG), "--out", str(model)]
    assert main(args) == 0
    assert model.exists()
    assert "held-out split" in capsys.readouterr().out

    monkeypatch.setenv("TRIAGE_ML_MODEL", str(model))
    assert (
        main(["compare", "baseline", "ml", "--config", str(CONFIG), "--dataset", str(GOLDEN)]) == 0
    )
    table = capsys.readouterr().out
    assert "baseline" in table and "ml" in table and "macro-F1" in table


def test_train_on_several_files_plus_generated(tmp_path, capsys):
    pytest.importorskip("sklearn")
    model = tmp_path / "ml.joblib"
    args = ["train", "ml", "--config", str(CONFIG), "--out", str(model), "--samples", "300"]
    assert main([*args, "--train-data", str(GOLDEN), str(GOLDEN), "--add-generated"]) == 0
    assert "trained ml on 288 alerts" in capsys.readouterr().out  # 80% of 60 + 300


def test_quality_gates_on_triage_view(capsys):
    assert main(["eval", "-q", "--min-attacks-caught", "0.99"]) == 1
    assert "attacks caught" in capsys.readouterr().err
    assert main(["eval", "-q", "--min-noise-closed", "0.5"]) == 0


def test_incidents_groups_a_stream_and_gates_on_tickets(tmp_path, capsys):
    # The golden set has timestamps and labels, so it works as a small stream.
    out = tmp_path / "incidents.json"
    args = ["incidents", "--dataset", str(GOLDEN), "--config", str(CONFIG)]
    assert main([*args, "--json", str(out)]) == 0
    text = capsys.readouterr().out
    assert "per incident" in text and "attack incidents:" in text
    report = json.loads(out.read_text())
    assert report["alerts"] == 30
    assert 0 < report["tickets"] <= report["alerts_to_analyst"]

    assert main([*args, "--max-tickets", "0"]) == 1
    assert "QUALITY GATE FAILED" in capsys.readouterr().err
    assert main([*args, "--min-caught", "0.5"]) == 0

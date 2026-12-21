"""The AIT-ADS builder joins alerts to their labels and samples them fairly."""

import importlib.util
import json
import zipfile
from pathlib import Path

import pytest

from alert_triage import dataset
from alert_triage.models import Label

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build_ait_dataset.py"


@pytest.fixture(scope="module")
def ait():
    spec = importlib.util.spec_from_file_location("build_ait_dataset", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def alert(n, ts, rule_id, description):
    return {
        "@timestamp": f"2022-01-21T00:00:{ts:02d}.000000Z",
        "id": f"1.{n}",
        "rule": {"id": rule_id, "level": 5, "description": description},
    }


@pytest.fixture
def source(tmp_path):
    """A one-scenario archive: 3 benign 400s, 2 attack 400s, one ambiguous IDS event."""
    alerts = [alert(i, i, "31101", "Web server 400 error code.") for i in range(5)]
    alerts.append(alert(5, 5, "86601", "Suricata: Alert - ET SCAN Nmap"))
    rows = ["time,name,ip,host,short,time_label,event_label"]
    for i in range(5):
        attack = i >= 3
        rows.append(
            f"{1642723200 + i},Wazuh: Web server 400 error code.,1,web,W,"
            f"{'dirb' if attack else 'false_positive'},{'dirb' if attack else '-'}"
        )
    rows.append(f"{1642723205},Suricata: Alert - ET SCAN Nmap,1,fw,S,service_scans,-")
    rows.append(f"{1642723205},AMiner: New value,1,web,A,false_positive,-")

    ads, labels = tmp_path / "ait_ads.zip", tmp_path / "alerts_csv.zip"
    with zipfile.ZipFile(ads, "w") as zf:
        zf.writestr("toy_wazuh.json", "".join(json.dumps(a) + "\n" for a in alerts))
    with zipfile.ZipFile(labels, "w") as zf:
        zf.writestr("alerts_csv/toy_alerts.txt", "\n".join(rows) + "\n")
    return ads, labels


def test_labels_follow_the_attack_step(ait):
    assert ait.label_for("dirb", "dirb") == "actionable"
    assert ait.label_for("false_positive", "dnsteal") == "actionable"
    assert ait.label_for("false_positive", "-") == "benign"
    assert ait.label_for("service_scans", "-") is None


def test_build_scenario_joins_labels_and_weights_samples(ait, source, tmp_path):
    records, stats = ait.build_scenario(*source, "toy", per_group=2)
    assert stats == {"benign": 3, "actionable": 2, "ambiguous": 1, "kept": 4}
    by_label = {r["label"]: r for r in records}
    assert by_label["benign"]["weight"] == 1.5  # 3 alerts, 2 kept
    assert by_label["actionable"]["weight"] == 1.0
    assert by_label["actionable"]["rationale"] == "AIT-ADS toy: attack step dirb"

    out = tmp_path / "toy.jsonl"
    ait.write(records, out, seed=1)
    loaded = dataset.load(out)
    assert sum(ex.weight for ex in loaded) == 5
    assert {ex.label for ex in loaded} == {Label.ACTIONABLE, Label.BENIGN}


def test_sample_does_not_depend_on_per_group_order(ait, source):
    small, _ = ait.build_scenario(*source, "toy", per_group=1)
    large, _ = ait.build_scenario(*source, "toy", per_group=3)
    assert {r["id"] for r in small} <= {r["id"] for r in large}


def test_stream_keeps_every_labelled_alert(ait, source, tmp_path):
    out = tmp_path / "stream.jsonl.gz"
    assert ait.write_stream(*source, ("toy",), out) == 5
    loaded = dataset.load(out)
    assert [ex.id for ex in loaded] == [f"toy-{n}" for n in range(5)]
    assert all(ex.weight == 1.0 for ex in loaded)

import io
import json
import threading
import time
import urllib.error
import urllib.request

import pytest

from alert_triage.classifiers.rules import RuleBasedClassifier
from alert_triage.incidents import IncidentTracker
from alert_triage.service import Triage, follow, is_triage_result, make_server, watch


@pytest.fixture
def triage(context):
    return Triage(RuleBasedClassifier(context), incidents=IncidentTracker())


def test_record_shape(triage, ssh_success_doc):
    rec = triage.record(ssh_success_doc)
    assert rec["alert"]["id"] == "1764666105.1"
    assert rec["alert"]["rule_id"] == "5715"
    assert rec["triage"]["label"] in {"actionable", "benign", "needs-context"}
    assert "raw" not in rec["alert"]
    assert triage.counts[rec["triage"]["label"]] == 1
    assert rec["incident"]["key"] == ["*", "203.0.113.5"]
    assert rec["incident"]["alerts"] == 1


def test_records_from_one_source_share_a_ticket(triage, golden):
    doc = golden[0].alert.raw  # A01, actionable
    first, second = triage.records([doc, doc])
    assert first["triage"]["label"] == "actionable"
    assert first["incident"]["status"] == "new-ticket"
    assert second["incident"]["status"] == "in-ticket"
    assert second["incident"]["id"] == first["incident"]["id"]
    assert second["incident"]["alerts"] == 2
    assert triage.incidents.tickets == 1


def test_grouping_can_be_turned_off(context, ssh_success_doc):
    rec = Triage(RuleBasedClassifier(context)).record(ssh_success_doc)
    assert "incident" not in rec


def test_watch_skips_junk_own_verdicts_and_low_levels(triage, ssh_success_doc):
    own = {
        "rule": {"level": 12, "groups": ["alert_triage"]},
        "data": {"integration": "alert-triage"},
    }
    lines = iter(["not json", "[1,2]", "", json.dumps(own), json.dumps(ssh_success_doc)])
    out = io.StringIO()
    stats = watch(triage, lines, out)
    assert stats == {"skipped_invalid": 2, "skipped_own": 1, "triaged": 1}
    assert len(out.getvalue().splitlines()) == 1

    out = io.StringIO()
    stats = watch(triage, iter([json.dumps(ssh_success_doc)]), out, min_level=7)
    assert stats == {"skipped_level": 1}


def test_is_triage_result():
    assert is_triage_result({"data": {"integration": "alert-triage"}})
    assert is_triage_result({"rule": {"groups": ["alert_triage"]}})
    assert not is_triage_result({"rule": {"groups": ["sshd"]}})


def _collect(gen, n, timeout=5.0):
    got = []
    deadline = time.time() + timeout
    while len(got) < n and time.time() < deadline:
        got.append(next(gen))
    return got


def test_follow_tails_new_lines_and_survives_rotation(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text("old\n")
    stop = threading.Event()
    gen = follow(path, poll=0.01, stop=stop.is_set)
    results = []

    def consume():
        for line in gen:
            results.append(line)

    t = threading.Thread(target=consume, daemon=True)
    t.start()
    time.sleep(0.1)
    with path.open("a") as fh:
        fh.write("one\n")
        fh.write("tw")  # partial line: must not be yielded yet
    time.sleep(0.1)
    with path.open("a") as fh:
        fh.write("o\n")
    time.sleep(0.1)
    # rotate: move away and start a new file, like Wazuh's daily rotation
    path.rename(tmp_path / "alerts.json.1")
    path.write_text("three\n")
    deadline = time.time() + 5
    while len(results) < 3 and time.time() < deadline:
        time.sleep(0.02)
    stop.set()
    t.join(timeout=2)
    assert results == ["one", "two", "three"]


def test_follow_from_start_and_waits_for_missing_file(tmp_path):
    path = tmp_path / "later.json"
    stop = threading.Event()
    results = []
    t = threading.Thread(
        target=lambda: results.extend(follow(path, poll=0.01, stop=stop.is_set)), daemon=True
    )
    t.start()
    time.sleep(0.05)
    path.write_text("first\nsecond\n")
    deadline = time.time() + 5
    while len(results) < 2 and time.time() < deadline:
        time.sleep(0.02)
    stop.set()
    t.join(timeout=2)
    assert results == ["first", "second"]


@pytest.fixture
def api(triage):
    server = make_server(triage, "127.0.0.1", 0, token="test-token")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def _post(url, body, token="test-token"):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, json.load(resp)


def test_api_classifies_single_and_batch(api, ssh_success_doc):
    status, body = _post(f"{api}/v1/classify", ssh_success_doc)
    assert status == 200 and body["alert"]["rule_id"] == "5715"

    status, body = _post(f"{api}/v1/classify", {"alerts": [ssh_success_doc, ssh_success_doc]})
    assert status == 200 and len(body["results"]) == 2


@pytest.mark.parametrize(
    "body, token, code",
    [
        ({"rule": {}}, None, 401),
        ({"rule": {}}, "wrong", 401),
        (b"not json", "test-token", 400),
        ([1, 2], "test-token", 400),
        ({"alerts": [1]}, "test-token", 400),
    ],
)
def test_api_rejects_bad_requests(api, body, token, code):
    with pytest.raises(urllib.error.HTTPError) as exc:
        _post(f"{api}/v1/classify", body, token=token)
    assert exc.value.code == code


def test_health_and_metrics(api, golden):
    with urllib.request.urlopen(f"{api}/healthz", timeout=5) as resp:
        assert json.load(resp)["classifier"] == "baseline"
    _post(f"{api}/v1/classify", golden[0].alert.raw)
    with urllib.request.urlopen(f"{api}/metrics", timeout=5) as resp:
        text = resp.read().decode()
    assert 'alert_triage_verdicts_total{label="needs-context"}' in text
    assert "alert_triage_tickets_total 1" in text
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(f"{api}/nope", timeout=5)
    assert exc.value.code == 404


def _verdict_alert(label="actionable", confidence="0.94", incident=None):
    # Shape of a verdict alert as Wazuh writes it (JSON-decoded numbers arrive as strings).
    return {
        "timestamp": "2026-12-08T06:18:05.120+0000",
        "rule": {"id": "111001", "level": 12, "groups": ["alert_triage"]},
        "data": {
            "integration": "alert-triage",
            "alert_triage": {
                "label": label,
                "reason": "top signals: level_critical",
                "confidence": confidence,
                "classifier": "ml",
                "source": {
                    "rule_id": "110101",
                    "rule_level": "12",
                    "description": "sshd: successful login after brute force",
                    "agent": "lab-manager",
                    "host": "lab-db-01",
                },
                **({"incident": incident} if incident else {}),
            },
        },
    }


def test_format_verdict(monkeypatch):
    from alert_triage.service import format_verdict

    monkeypatch.delenv("TRIAGE_TIMEZONE", raising=False)
    text = format_verdict(_verdict_alert())
    head, reason = text.splitlines()
    assert head.startswith("06:18:05  ACTIONABLE")
    assert "0.94" in head and "lab-db-01" in head and "rule 110101 (level 12)" in head
    assert "top signals: level_critical" in reason and "[ml]" in reason
    assert format_verdict({"rule": {"id": "5715"}}) is None
    assert "?" in format_verdict(_verdict_alert(confidence="n/a"))
    assert "\033[" in format_verdict(_verdict_alert(), colour=True)
    assert "ticket" not in reason


def test_format_verdict_names_the_ticket():
    from alert_triage.service import format_verdict

    ticket = {"id": "0a1b2c3d-20261208T061800", "status": "new-ticket", "alerts": "1"}
    reason = format_verdict(_verdict_alert(incident=ticket)).splitlines()[1]
    assert "NEW TICKET 0a1b2c3d-20261208T061800 (1 alerts)" in reason
    more = {**ticket, "status": "in-ticket", "alerts": "5"}
    assert "ticket 0a1b2c3d-20261208T061800 (5 alerts)" in format_verdict(
        _verdict_alert(incident=more)
    )
    quiet = {**ticket, "status": "quiet"}
    assert "ticket" not in format_verdict(_verdict_alert(incident=quiet))


def test_feed_shows_verdicts_and_optionally_alerts(ssh_success_doc):
    from alert_triage.service import feed

    lines = ["junk", "[]", json.dumps(ssh_success_doc), json.dumps(_verdict_alert())]
    quiet = io.StringIO()
    feed(iter(lines), quiet)
    assert "ACTIONABLE" in quiet.getvalue() and "5715" not in quiet.getvalue()

    loud = io.StringIO()
    feed(iter(lines), loud, show_alerts=True)
    assert "rule 5715 (level 3)" in loud.getvalue()
    assert loud.getvalue().count("111001") == 0  # verdict alerts aren't echoed as alerts


def test_feed_clock_follows_timezone(monkeypatch):
    from alert_triage.service import local_clock

    monkeypatch.setenv("TRIAGE_TIMEZONE", "Asia/Kolkata")
    assert local_clock("2026-12-08T06:18:05.120+0000") == "11:48:05"
    monkeypatch.setenv("TRIAGE_TIMEZONE", "Bad/Zone")
    assert local_clock("2026-12-08T06:18:05.120+0000") == "06:18:05"
    assert local_clock(None) == ""

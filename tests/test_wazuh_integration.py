"""End to end: integration script -> triage API -> Wazuh analysis queue (a fake socket)."""

import importlib.util
import json
import socket
import tempfile
import threading
from pathlib import Path

import pytest

from alert_triage.classifiers.rules import RuleBasedClassifier
from alert_triage.incidents import IncidentTracker
from alert_triage.service import Triage, make_server

SCRIPT = Path(__file__).resolve().parents[1] / "wazuh" / "integrations" / "custom-alert-triage.py"


@pytest.fixture
def integration(monkeypatch, tmp_path):
    # AF_UNIX paths are limited to ~104 bytes on macOS, so keep this one short.
    sock_dir = tempfile.mkdtemp(prefix="at-")
    queue = Path(sock_dir) / "q"
    monkeypatch.setenv("ALERT_TRIAGE_QUEUE", str(queue))
    monkeypatch.setenv("ALERT_TRIAGE_LOG", str(tmp_path / "integrations.log"))
    spec = importlib.util.spec_from_file_location("custom_alert_triage", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    receiver.bind(str(queue))
    receiver.settimeout(5)
    yield module, receiver, tmp_path
    receiver.close()
    queue.unlink(missing_ok=True)


@pytest.fixture
def api(context):
    triage = Triage(RuleBasedClassifier(context), incidents=IncidentTracker())
    server = make_server(triage, "127.0.0.1", 0, token="t0ken")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/v1/classify"
    server.shutdown()
    server.server_close()


def _alert_file(tmp_path, doc):
    path = tmp_path / "alert.json"
    path.write_text(json.dumps(doc))
    return str(path)


def test_verdict_reaches_the_queue(integration, api, golden):
    module, receiver, tmp_path = integration
    doc = golden[0].alert.raw  # A01, an actionable alert from agent lab-01
    assert module.main(["x", _alert_file(tmp_path, doc), "t0ken", api]) == 0

    message = receiver.recv(65536).decode()
    prefix, location, payload = message.split(":", 2)
    assert prefix == "1"
    assert location.endswith("->alert-triage") and "lab-01" in location
    event = json.loads(payload)
    assert event["integration"] == "alert-triage"
    assert event["alert_triage"]["label"] == "actionable"
    assert event["alert_triage"]["source"]["rule_id"] == "110101"
    incident = event["alert_triage"]["incident"]
    assert incident["status"] == "new-ticket" and incident["alerts"] == 1

    # The same alert again joins the open ticket.
    assert module.main(["x", _alert_file(tmp_path, doc), "t0ken", api]) == 0
    again = json.loads(receiver.recv(65536).decode().split(":", 2)[2])
    assert again["alert_triage"]["incident"]["status"] == "in-ticket"
    assert again["alert_triage"]["incident"]["id"] == incident["id"]


def test_own_verdicts_are_not_retriaged(integration, api):
    module, receiver, tmp_path = integration
    own = {
        "rule": {"level": 12, "groups": ["alert_triage"]},
        "data": {"integration": "alert-triage"},
    }
    assert module.main(["x", _alert_file(tmp_path, own), "t0ken", api]) == 0
    receiver.settimeout(0.2)
    with pytest.raises(TimeoutError):
        receiver.recv(65536)


def test_api_failure_is_logged_not_raised(integration, ssh_success_doc):
    module, _, tmp_path = integration
    code = module.main(
        ["x", _alert_file(tmp_path, ssh_success_doc), "", "http://127.0.0.1:9/v1/classify"]
    )
    assert code == 1
    assert "triage API call failed" in (tmp_path / "integrations.log").read_text()


def test_wrong_token_fails_cleanly(integration, api, ssh_success_doc):
    module, _, tmp_path = integration
    assert module.main(["x", _alert_file(tmp_path, ssh_success_doc), "wrong", api]) == 1

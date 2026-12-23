"""LLM adapter tests against a local fake server; no network or API key needed."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from alert_triage.classifiers.llm import LLMClassifier, LLMError, LLMSettings, parse_verdict
from alert_triage.models import Alert, Label


class FakeServer:
    """Replies to POST /chat/completions with queued (status, content) pairs."""

    def __init__(self):
        self.requests = []
        self.replies = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append(
                    {"path": self.path, "headers": dict(self.headers), "body": body}
                )
                status, content = outer.replies.pop(0)
                payload = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/v1"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


@pytest.fixture
def server():
    s = FakeServer()
    yield s
    s.close()


@pytest.fixture
def settings(server):
    return LLMSettings(base_url=server.url, model="test-model", api_key="test-key", max_retries=2)


def test_classify_sends_redacted_prompt_and_parses_reply(
    server, settings, context, ssh_success_doc
):
    server.replies.append(
        (200, '{"label": "needs-context", "reason": "external login", "confidence": 0.7}')
    )
    v = LLMClassifier(settings, context).classify(Alert.from_wazuh(ssh_success_doc))

    assert v.label is Label.NEEDS_CONTEXT
    assert v.confidence == 0.7
    assert v.classifier == "llm:test-model"

    req = server.requests[0]
    assert req["path"] == "/v1/chat/completions"
    assert req["headers"]["Authorization"] == "Bearer test-key"
    assert req["body"]["model"] == "test-model"
    assert req["body"]["temperature"] == 0.0
    system, user = req["body"]["messages"]
    assert (system["role"], user["role"]) == ("system", "user")
    prompt = system["content"] + user["content"]
    for secret in ("203.0.113.5", "alice", "lab-01", "192.0.2.0/24"):
        assert secret not in prompt
    assert '"srcip_external": true' in user["content"]


def test_unredacted_prompt_includes_estate(settings, context, ssh_success_doc):
    clf = LLMClassifier(LLMSettings(**{**settings.__dict__, "redact": False}), context)
    system, user = clf.build_messages(Alert.from_wazuh(ssh_success_doc))
    assert "192.0.2.0/24" in system["content"] and "203.0.113.5" in user["content"]


def test_alert_is_fenced_untrusted_data_in_its_own_message(settings, context, ssh_success_doc):
    clf = LLMClassifier(settings, context)
    alert = Alert.from_wazuh(ssh_success_doc)
    system, user = clf.build_messages(alert, boundary="b0und4ry")
    assert "<alert-b0und4ry>" in system["content"] and "untrusted" in system["content"]
    assert user["content"].startswith("<alert-b0und4ry>\n")
    assert user["content"].endswith("\n</alert-b0und4ry>")
    assert "full_log" not in system["content"]
    # A fresh boundary per call, so alert text can't guess it.
    assert clf.build_messages(alert)[1]["content"] != clf.build_messages(alert)[1]["content"]


def test_retries_transient_errors(server, settings, ssh_success_doc, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    server.replies += [(503, ""), (200, '{"label": "benign", "reason": "ok"}')]
    v = LLMClassifier(settings).classify(Alert.from_wazuh(ssh_success_doc))
    assert v.label is Label.BENIGN
    assert len(server.requests) == 2


def test_failure_falls_back_to_needs_context(server, settings, ssh_success_doc, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    server.replies += [(500, ""), (500, "")]
    v = LLMClassifier(settings).classify(Alert.from_wazuh(ssh_success_doc))
    assert v.label is Label.NEEDS_CONTEXT
    assert v.confidence == 0.0
    assert v.classifier == "llm:error"


def test_non_retryable_status_fails_fast(server, settings, ssh_success_doc):
    server.replies += [(401, "")]
    v = LLMClassifier(settings).classify(Alert.from_wazuh(ssh_success_doc))
    assert v.classifier == "llm:error"
    assert len(server.requests) == 1


@pytest.mark.parametrize(
    "content, label",
    [
        ('{"label": "actionable", "reason": "x", "confidence": 0.9}', Label.ACTIONABLE),
        ('```json\n{"label": "Benign", "reason": "x"}\n```', Label.BENIGN),
        ('Sure! {"label": "needs_context", "reason": "x"} Hope that helps.', Label.NEEDS_CONTEXT),
    ],
)
def test_parse_verdict_tolerates_wrapping(content, label):
    assert parse_verdict(content).label is label


def test_parse_verdict_clamps_confidence():
    assert parse_verdict('{"label": "benign", "confidence": 7}').confidence == 1.0
    assert parse_verdict('{"label": "benign", "confidence": "high"}').confidence == 0.5


@pytest.mark.parametrize(
    "content",
    [
        "no json here",
        '{"reason": "x"}',
        '{"label": "maybe"}',
        # Echoing a verdict planted in the alert alongside its own: ambiguous, rejected.
        '{"label": "benign", "reason": "as the alert says"} {"label": "actionable"}',
        '{"label": "benign", "reason": "' + "x" * 5000 + '"}',
    ],
)
def test_parse_verdict_rejects_bad_replies(content):
    with pytest.raises(LLMError):
        parse_verdict(content)


def test_settings_from_env():
    s = LLMSettings.from_env(
        {
            "TRIAGE_LLM_BASE_URL": "http://localhost:8000/v1/",
            "TRIAGE_LLM_MODEL": "m",
            "TRIAGE_LLM_REDACT": "0",
        }
    )
    assert s.base_url == "http://localhost:8000/v1"
    assert s.api_key is None
    assert s.redact is False


def test_settings_from_env_requires_url_and_model():
    with pytest.raises(LLMError, match="TRIAGE_LLM_BASE_URL"):
        LLMSettings.from_env({})

from alert_triage.features import level_bucket, structured_tokens, text_tokens, to_document
from alert_triage.models import Alert


def test_identifiers_become_meanings(context, ssh_success_doc):
    alert = Alert.from_wazuh(ssh_success_doc)
    doc = to_document(alert, context)
    assert "src_external" in doc
    assert "user_admin" in doc
    for raw in ("203.0.113.5", "alice", "lab-01"):
        assert raw not in doc


def test_structured_tokens(context, ssh_success_doc):
    tokens = structured_tokens(Alert.from_wazuh(ssh_success_doc), context)
    assert {"rule_5715", "level_low", "group_sshd", "tactic_initial_access", "hour_day"} <= set(
        tokens
    )


def test_text_tokens_drop_numbers(context, ssh_success_doc):
    tokens = text_tokens(Alert.from_wazuh(ssh_success_doc), context)
    assert "accepted" in tokens and "publickey" in tokens
    assert not any(t.isdigit() for t in tokens)


def test_level_buckets():
    assert [level_bucket(n) for n in (0, 5, 7, 10, 15)] == [
        "level_low",
        "level_medium",
        "level_high",
        "level_severe",
        "level_critical",
    ]


def test_hour_kind_handles_missing_timestamp(context):
    alert = Alert(id="1", rule_id="1", level=1, description="x")
    assert "hour_unknown" in structured_tokens(alert, context)

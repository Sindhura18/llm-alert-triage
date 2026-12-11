import pytest

from alert_triage.models import Alert, Label, Verdict


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("actionable", Label.ACTIONABLE),
        ("Benign", Label.BENIGN),
        ("needs_context", Label.NEEDS_CONTEXT),
        (" needs context ", Label.NEEDS_CONTEXT),
    ],
)
def test_label_parse_is_forgiving(raw, expected):
    assert Label.parse(raw) is expected


def test_label_parse_rejects_unknown():
    with pytest.raises(ValueError, match="unknown label"):
        Label.parse("suspicious")


def test_alert_from_wazuh(ssh_success_doc):
    alert = Alert.from_wazuh(ssh_success_doc)
    assert alert.rule_id == "5715"
    assert alert.level == 3
    assert alert.groups == ("syslog", "sshd", "authentication_success")
    assert alert.mitre_tactics == ("Initial Access",)
    assert alert.agent_name == "lab-01"
    assert alert.srcip == "203.0.113.5"
    assert alert.user == "alice"
    assert alert.raw is ssh_success_doc


def test_alert_from_minimal_document():
    alert = Alert.from_wazuh({"rule": {"id": 1, "level": "5"}})
    assert alert.level == 5
    assert alert.srcip is None and alert.user is None
    assert alert.groups == ()


def test_verdict_rejects_bad_confidence():
    with pytest.raises(ValueError):
        Verdict(Label.BENIGN, "x", confidence=1.5)


def test_verdict_to_dict():
    v = Verdict(Label.NEEDS_CONTEXT, "why", 0.12345, "baseline")
    assert v.to_dict() == {
        "label": "needs-context",
        "reason": "why",
        "confidence": 0.123,
        "classifier": "baseline",
    }


def test_host_comes_from_syslog_header_for_manager_read_logs():
    doc = {
        "rule": {"id": "5715", "level": 3},
        "agent": {"id": "000", "name": "lab-manager"},
        "predecoder": {"hostname": "lab-db-01"},
    }
    assert Alert.from_wazuh(doc).agent_name == "lab-db-01"
    doc["agent"] = {"id": "003", "name": "web-agent"}
    assert Alert.from_wazuh(doc).agent_name == "web-agent"


def test_suricata_alert_relayed_by_wazuh_keeps_its_source_ip():
    alert = Alert.from_wazuh(
        {"rule": {"id": "86601"}, "data": {"src_ip": "198.51.100.7", "dest_ip": "192.0.2.1"}}
    )
    assert alert.srcip == "198.51.100.7"

import json

from alert_triage.redaction import Redactor


def test_redacts_ips_users_and_hosts_everywhere(ssh_success_doc):
    out = Redactor().redact(ssh_success_doc)
    text = json.dumps(out)
    for secret in ("203.0.113.5", "192.0.2.11", "alice", "lab-01"):
        assert secret not in text
    assert out["data"]["srcip"].startswith("IP_")
    assert out["data"]["srcip"] != out["agent"]["ip"]
    assert out["data"]["dstuser"] == "USER_1"
    assert "USER_1" in out["full_log"] and "HOST_1" in out["full_log"]
    # rule metadata is kept so the model can still reason about it
    assert out["rule"]["description"] == "sshd: authentication success."


def test_original_is_untouched(ssh_success_doc):
    before = json.dumps(ssh_success_doc, sort_keys=True)
    Redactor().redact(ssh_success_doc)
    assert json.dumps(ssh_success_doc, sort_keys=True) == before


def test_tokens_are_stable_within_one_redactor():
    r = Redactor()
    assert r.token("IP", "198.51.100.1") == r.token("IP", "198.51.100.1") == "IP_1"
    assert r.token("IP", "198.51.100.2") == "IP_2"


def test_longer_names_win_over_prefixes():
    doc = {"data": {"srcuser": "bob", "dstuser": "bobby"}, "full_log": "bob su to bobby"}
    out = Redactor().redact(doc)
    assert "bob" not in out["full_log"]
    assert out["full_log"].split()[0] != out["full_log"].split()[-1]

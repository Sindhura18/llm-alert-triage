import pytest

from alert_triage.classifiers.rules import RuleBasedClassifier
from alert_triage.evaluation import evaluate
from alert_triage.models import Alert, Label


def make(**kw):
    defaults = {"id": "t", "rule_id": "1", "level": 5, "description": "test"}
    return Alert(**{**defaults, **kw})


@pytest.fixture
def clf(context):
    return RuleBasedClassifier(context)


def test_attack_group_is_actionable(clf):
    v = clf.classify(make(groups=("web", "web_shell")))
    assert v.label is Label.ACTIONABLE
    assert v.classifier == "baseline:attack-group"


def test_post_compromise_tactic_needs_level_8(clf):
    assert clf.classify(make(level=10, mitre_tactics=("Persistence",))).label is Label.ACTIONABLE
    assert clf.classify(make(level=7, mitre_tactics=("Persistence",))).label is Label.NEEDS_CONTEXT


def test_high_level_is_actionable(clf):
    assert clf.classify(make(level=13)).label is Label.ACTIONABLE


def test_trusted_login_by_known_account_is_benign(clf):
    v = clf.classify(
        make(groups=("sshd", "authentication_success"), srcip="192.0.2.50", user="alice")
    )
    assert v.label is Label.BENIGN
    assert "192.0.2.50" in v.reason


def test_login_from_external_ip_is_not_trusted_login(clf):
    v = clf.classify(
        make(groups=("sshd", "authentication_success"), srcip="203.0.113.9", user="alice")
    )
    assert v.classifier != "baseline:trusted-login"


def test_routine_by_unknown_account_is_not_benign(clf):
    v = clf.classify(make(groups=("dpkg",), user="mallory"))
    assert v.label is Label.NEEDS_CONTEXT


def test_nothing_matching_needs_context(clf):
    v = clf.classify(make(level=6))
    assert v.label is Label.NEEDS_CONTEXT
    assert v.confidence == 0.5


def test_baseline_does_not_regress_on_golden_set(clf, golden):
    """Guards the floor every other classifier is compared against."""
    report = evaluate(clf, golden)
    assert report.macro_f1 >= 0.70
    assert len(report.dangerous_misses) <= 1

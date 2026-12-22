from datetime import UTC, datetime, timedelta

import pytest

from alert_triage.dataset import LabelledAlert
from alert_triage.incidents import (
    format_incident_report,
    group,
    incident_key,
    score_incidents,
)
from alert_triage.models import Alert, Label

A, B, N = Label.ACTIONABLE, Label.BENIGN, Label.NEEDS_CONTEXT
T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


def alert(minute: float, host="web-01", srcip="10.0.0.5", user=None, agent_id="001") -> Alert:
    when = T0 + timedelta(minutes=minute)
    return Alert(
        id=str(minute),
        rule_id="1",
        level=3,
        description="",
        agent_name=host,
        srcip=srcip,
        user=user,
        raw={"@timestamp": when.isoformat(), "agent": {"id": agent_id, "name": host}},
    )


def test_key_is_the_source_ip_on_any_host():
    assert incident_key(alert(0)) == ("*", "10.0.0.5")
    assert incident_key(alert(0, host="db-01")) == ("*", "10.0.0.5")


def test_without_a_source_ip_the_key_is_host_and_user():
    assert incident_key(alert(0, srcip=None, user="bob")) == ("web-01 (001)", "bob")
    # Agents can share a name; the ID tells them apart.
    assert incident_key(alert(0, srcip=None, agent_id="002")) == ("web-01 (002)", "-")
    # Logs the manager reads itself: the host is the one named in the log.
    assert incident_key(alert(0, srcip=None, agent_id="000")) == ("web-01", "-")


def test_alerts_with_one_key_close_in_time_form_one_incident():
    incidents = group([alert(0), alert(10), alert(35), alert(50)], [B] * 4)
    assert [inc.members for inc in incidents] == [[0, 1, 2, 3]]
    assert incidents[0].first == T0
    assert incidents[0].last == T0 + timedelta(minutes=50)


def test_a_long_gap_opens_a_new_incident():
    incidents = group([alert(0), alert(10), alert(41)], [B] * 3, gap=timedelta(minutes=30))
    assert [inc.members for inc in incidents] == [[0, 1], [2]]


def test_different_keys_never_merge_and_input_order_does_not_matter():
    alerts = [alert(5, srcip="10.0.0.6"), alert(0), alert(1, srcip=None), alert(2, host="db-01")]
    incidents = group(alerts, [B] * 4)
    assert sorted(inc.members for inc in incidents) == [[0], [1, 3], [2]]


def test_quiet_incidents_roll_over_but_escalated_ones_stay_open():
    # One alert every 10 minutes for three hours.
    alerts = [alert(10 * i) for i in range(18)]
    quiet = group(alerts, [B] * 18, max_span=timedelta(hours=1))
    assert [inc.size for inc in quiet] == [6, 6, 6]

    labels = [B] * 18
    labels[2] = A
    loud = group(alerts, labels, max_span=timedelta(hours=1))
    assert [inc.size for inc in loud] == [18]


def test_most_severe_verdict_wins():
    assert group([alert(0), alert(1), alert(2)], [B, N, B])[0].label is N
    assert group([alert(0), alert(1), alert(2)], [N, A, B])[0].label is A
    incident = group([alert(0), alert(1)], [B, B])[0]
    assert incident.label is B and not incident.escalated


def test_alerts_without_time_stand_alone():
    untimed = Alert(id="u", rule_id="1", level=3, description="", srcip="10.0.0.5")
    incidents = group([alert(0), untimed, alert(1)], [B, A, B])
    assert sorted(inc.members for inc in incidents) == [[0, 2], [1]]
    assert incidents[-1].first is None


def test_length_mismatch():
    with pytest.raises(ValueError):
        group([alert(0)], [])


def labelled(alerts, labels):
    pairs = zip(alerts, labels, strict=True)
    return [LabelledAlert(f"x{i}", lab, "", a) for i, (a, lab) in enumerate(pairs)]


def test_score_incidents_counts_tickets_against_alerts():
    alerts = [
        # A scan: 3 attack alerts, only one of them escalated by the classifier.
        alert(0, srcip="10.0.0.9"),
        alert(0.1, srcip="10.0.0.9", host="db-01"),
        alert(0.2, srcip="10.0.0.9"),
        # A missed attack.
        alert(5, srcip="10.0.0.7"),
        # Noise: one false ticket, one closed incident.
        alert(0, srcip="10.0.0.5"),
        alert(1, srcip="10.0.0.5"),
        alert(0, srcip="10.0.0.6"),
    ]
    truth = [A, A, A, A, B, B, B]
    pred = [A, B, B, B, N, B, B]
    report = score_incidents("test", labelled(alerts, truth), pred)

    assert (report.alerts, report.alerts_to_analyst) == (7, 2)
    assert (report.incidents, report.tickets) == (4, 2)
    assert (report.attack_incidents, report.attack_incidents_caught) == (2, 1)
    assert (report.noise_incidents, report.noise_incidents_closed) == (2, 1)
    assert (report.attack_alerts_caught, report.attack_alerts_covered) == (1, 3)
    assert report.caught == 0.5 and report.closed == 0.5
    assert [m["key"] for m in report.missed] == [["*", "10.0.0.7"]]
    assert report.largest[0]["alerts"] == 3
    assert report.largest[0]["true_labels"] == {"actionable": 3}

    text = format_incident_report(report)
    assert "attack incidents: 1 of 2 caught" in text
    assert "* / 10.0.0.7: 1 alerts" in text
    assert report.to_dict()["attack_incidents_caught_share"] == 0.5

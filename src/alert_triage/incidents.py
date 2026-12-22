"""Group alerts into incidents, so an analyst gets one ticket per activity.

A web scan raises thousands of alerts in a minute and a DNS exfiltration tens
of thousands over two days. Per-alert triage sends each of them to an
analyst; grouped, each is one ticket.

Grouping is deliberately simple, so an analyst can predict it:

- alerts with the same *key* belong together. The key is the source IP when
  the alert has one, whichever host or sensor saw it (one scanner hitting
  five servers is one incident); otherwise the host plus the user.
- an incident stays open while its alerts keep coming: a gap longer than
  ``gap`` closes it.
- a quiet incident (nothing escalated yet) is also closed after ``max_span``,
  so a host's all-day background noise can't swallow a later attack. An
  escalated one stays open: once an analyst has a ticket, more of the same
  goes into it.

An incident's verdict is its most severe alert's verdict, so it reaches an
analyst if any of its alerts would.

``IncidentTracker`` applies these rules to alerts as they arrive (the live
service); ``group`` runs a whole labelled stream through it (evaluation).
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from alert_triage.dataset import LabelledAlert
from alert_triage.features import alert_time
from alert_triage.models import Alert, Label

SEVERITY = {Label.BENIGN: 0, Label.NEEDS_CONTEXT: 1, Label.ACTIONABLE: 2}
ANY_HOST = "*"


def incident_key(alert: Alert) -> tuple[str, str]:
    """(host, entity): ``("*", source IP)``, else (host, user or ``-``).

    The host is the agent, by ID as well as name since names need not be
    unique; for logs the manager reads itself, the host named in the log.
    """
    if alert.srcip:
        return ANY_HOST, alert.srcip
    agent_id = str((alert.raw.get("agent") or {}).get("id", ""))
    host = alert.agent_name or "-"
    if agent_id not in ("", "000"):
        host = f"{host} ({agent_id})"
    return host, alert.user or "-"


class Status(StrEnum):
    """What one alert did to its incident, from the analyst's point of view."""

    QUIET = "quiet"  # the incident isn't a ticket (yet)
    NEW_TICKET = "new-ticket"  # this alert made the incident a ticket
    RAISED = "raised"  # this alert raised an open ticket from needs-context to actionable
    IN_TICKET = "in-ticket"  # more of an open ticket


@dataclass
class Incident:
    key: tuple[str, str]
    first: datetime | None
    last: datetime | None
    size: int = 0
    members: list[int] = field(default_factory=list)  # positions in the input (batch only)
    label: Label = Label.BENIGN
    rules: set[str] = field(default_factory=set)

    @property
    def escalated(self) -> bool:
        return self.label is not Label.BENIGN

    @property
    def id(self) -> str:
        """Stable for the incident's lifetime: its key and when it started."""
        digest = hashlib.sha1("|".join(self.key).encode()).hexdigest()[:8]
        return f"{digest}-{self.first:%Y%m%dT%H%M%S}" if self.first else digest

    def add(self, when: datetime | None, rule_id: str, label: Label) -> Status:
        before = self.label
        self.size += 1
        if when is not None and (self.last is None or when > self.last):
            self.last = when
        self.rules.add(rule_id)
        if SEVERITY[label] > SEVERITY[self.label]:
            self.label = label
        if not self.escalated:
            return Status.QUIET
        if before is Label.BENIGN:
            return Status.NEW_TICKET
        return Status.RAISED if self.label is not before else Status.IN_TICKET

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "key": list(self.key),
            "first": self.first.isoformat(timespec="seconds") if self.first else None,
            "alerts": self.size,
            "label": self.label.value,
        }


class IncidentTracker:
    """Groups alerts into incidents as they arrive; the rules are in the module docstring.

    Holds only open incidents: one whose key has been quiet for longer than
    ``gap`` is dropped, so memory follows the number of active keys.
    """

    def __init__(
        self, gap: timedelta = timedelta(minutes=30), max_span: timedelta = timedelta(hours=1)
    ) -> None:
        self.gap = gap
        self.max_span = max_span
        self.open: dict[tuple[str, str], Incident] = {}
        self.tickets = 0
        self._latest: datetime | None = None
        self._since_prune = 0

    def add(
        self, alert: Alert, label: Label, when: datetime | None = None
    ) -> tuple[Incident, Status, bool]:
        """File one alert. Returns its incident, what it did to it, and whether it opened it.

        ``when`` defaults to the alert's own timestamp; an alert with neither
        is an incident of its own.
        """
        when = when or alert_time(alert)
        key = incident_key(alert)
        if when is None:
            alone = Incident(key, None, None)
            status = alone.add(None, alert.rule_id, label)
            self.tickets += status is Status.NEW_TICKET
            return alone, status, True
        current = self.open.get(key)
        opened = (
            current is None
            or current.first is None
            or current.last is None
            or when - current.last > self.gap
            or (not current.escalated and when - current.first >= self.max_span)
        )
        inc = Incident(key, when, when) if opened or current is None else current
        if opened:
            self.open[key] = inc
        status = inc.add(when, alert.rule_id, label)
        self.tickets += status is Status.NEW_TICKET
        self._prune(when)
        return inc, status, opened

    def _prune(self, when: datetime) -> None:
        if self._latest is None or when > self._latest:
            self._latest = when
        self._since_prune += 1
        if self._since_prune < 1000:
            return
        self._since_prune = 0
        cutoff = self._latest - self.gap
        self.open = {
            k: inc for k, inc in self.open.items() if inc.last is not None and inc.last >= cutoff
        }


def group(
    alerts: Sequence[Alert],
    labels: Sequence[Label],
    gap: timedelta = timedelta(minutes=30),
    max_span: timedelta = timedelta(hours=1),
) -> list[Incident]:
    """Group alerts, each with its predicted label, into incidents.

    Alerts are filed in time order through the same tracker the live service
    uses. Alerts without a timestamp each become their own incident.
    """
    if len(alerts) != len(labels):
        raise ValueError("alerts and labels differ in length")
    tracker = IncidentTracker(gap, max_span)
    times = [alert_time(a) for a in alerts]
    timed = sorted((t, i) for i, t in enumerate(times) if t is not None)
    untimed = [i for i, t in enumerate(times) if t is None]
    incidents: list[Incident] = []
    for when, i in [*timed, *((None, i) for i in untimed)]:
        inc, _, opened = tracker.add(alerts[i], labels[i], when)
        if opened:
            incidents.append(inc)
        inc.members.append(i)
    return incidents


@dataclass
class IncidentReport:
    """Per-alert triage against the same triage grouped into incidents.

    Ground truth for an incident: it is an *attack incident* if any of its
    alerts is labelled actionable, and *noise* if all are benign. Counts are
    not weighted: grouping needs every alert, not a sample.
    """

    classifier: str
    alerts: int
    alerts_to_analyst: int
    incidents: int
    tickets: int
    attack_incidents: int
    attack_incidents_caught: int
    noise_incidents: int
    noise_incidents_closed: int
    attack_alerts: int
    attack_alerts_caught: int  # per alert
    attack_alerts_covered: int  # inside an escalated incident
    missed: list[dict[str, Any]] = field(default_factory=list)
    largest: list[dict[str, Any]] = field(default_factory=list)

    @property
    def caught(self) -> float:
        return _ratio(self.attack_incidents_caught, self.attack_incidents)

    @property
    def closed(self) -> float:
        return _ratio(self.noise_incidents_closed, self.noise_incidents)

    def to_dict(self) -> dict[str, Any]:
        return {
            **{k: v for k, v in vars(self).items() if k not in ("missed", "largest")},
            "attack_incidents_caught_share": round(self.caught, 4),
            "noise_incidents_closed_share": round(self.closed, 4),
            "missed": self.missed,
            "largest": self.largest,
        }


def _ratio(num: float, den: float) -> float:
    return num / den if den else 0.0


def _summary(inc: Incident, examples: Sequence[LabelledAlert]) -> dict[str, Any]:
    truth = Counter(examples[m].label.value for m in inc.members)
    return {
        "key": list(inc.key),
        "first": inc.first.isoformat(timespec="seconds") if inc.first else None,
        "last": inc.last.isoformat(timespec="seconds") if inc.last else None,
        "alerts": inc.size,
        "verdict": inc.label.value,
        "rules": len(inc.rules),
        "true_labels": dict(truth),
        "first_alert": examples[inc.members[0]].id,
    }


def score_incidents(
    classifier: str,
    examples: Sequence[LabelledAlert],
    y_pred: Sequence[Label],
    gap: timedelta = timedelta(minutes=30),
    max_span: timedelta = timedelta(hours=1),
    largest: int = 10,
) -> IncidentReport:
    incidents = group([ex.alert for ex in examples], y_pred, gap=gap, max_span=max_span)
    truth = [ex.label for ex in examples]
    attack = [inc for inc in incidents if any(truth[m] is Label.ACTIONABLE for m in inc.members)]
    noise = [inc for inc in incidents if all(truth[m] is Label.BENIGN for m in inc.members)]
    escalated = [inc for inc in incidents if inc.escalated]
    return IncidentReport(
        classifier=classifier,
        alerts=len(examples),
        alerts_to_analyst=sum(p is not Label.BENIGN for p in y_pred),
        incidents=len(incidents),
        tickets=len(escalated),
        attack_incidents=len(attack),
        attack_incidents_caught=sum(inc.escalated for inc in attack),
        noise_incidents=len(noise),
        noise_incidents_closed=sum(not inc.escalated for inc in noise),
        attack_alerts=truth.count(Label.ACTIONABLE),
        attack_alerts_caught=sum(
            t is Label.ACTIONABLE and p is not Label.BENIGN
            for t, p in zip(truth, y_pred, strict=True)
        ),
        attack_alerts_covered=sum(
            truth[m] is Label.ACTIONABLE for inc in escalated for m in inc.members
        ),
        missed=[_summary(inc, examples) for inc in attack if not inc.escalated],
        largest=[
            _summary(inc, examples)
            for inc in sorted(escalated, key=lambda inc: inc.size, reverse=True)[:largest]
        ],
    )


def format_incident_report(r: IncidentReport) -> str:
    lines = [
        f"classifier: {r.classifier}    alerts: {r.alerts:,}    incidents: {r.incidents:,}",
        "",
        f"{'':<26}{'per alert':>12}{'per incident':>14}",
        f"{'sent to an analyst':<26}{r.alerts_to_analyst:>12,}{r.tickets:>14,}",
        f"{'attacks caught':<26}"
        f"{_ratio(r.attack_alerts_caught, r.attack_alerts):>12.3f}{r.caught:>14.3f}",
        f"{'noise closed':<26}{'':>12}{r.closed:>14.3f}",
        "",
        f"attack incidents: {r.attack_incidents_caught} of {r.attack_incidents} caught; "
        f"attack alerts inside a ticket: "
        f"{_ratio(r.attack_alerts_covered, r.attack_alerts):.3f}",
        f"noise incidents: {r.noise_incidents_closed:,} of {r.noise_incidents:,} closed",
    ]
    if r.largest:
        lines += ["", "largest tickets:"]
        lines += [_line(s) for s in r.largest]
    if r.missed:
        lines += ["", "missed attack incidents:"]
        lines += [_line(s) for s in r.missed]
    return "\n".join(lines)


def _line(s: dict[str, Any]) -> str:
    truth = ", ".join(f"{n:,} {label}" for label, n in sorted(s["true_labels"].items()))
    when = f"{_minute(s['first'])} .. {_minute(s['last'])}" if s["first"] else "no time"
    return (
        f"  {s['key'][0]} / {s['key'][1]}: {s['alerts']:,} alerts, {s['rules']} rules, "
        f"{when}, verdict {s['verdict']} (truth: {truth})"
    )


def _minute(iso: str) -> str:
    return iso[:16].replace("T", " ")

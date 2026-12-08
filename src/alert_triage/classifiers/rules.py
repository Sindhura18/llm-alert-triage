"""Offline, rule-based baseline.

Deliberately simple heuristics an analyst would apply in their head. It needs
no model and no network, so it gives every other classifier a floor to beat
and keeps the evaluation runnable in CI.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from alert_triage.classifiers.base import Classifier
from alert_triage.config import TriageContext
from alert_triage.models import Alert, Label, Verdict

# MITRE tactics that almost always mean someone is already inside.
POST_COMPROMISE_TACTICS = frozenset(
    {
        "Persistence",
        "Privilege Escalation",
        "Defense Evasion",
        "Command and Control",
        "Exfiltration",
        "Impact",
    }
)

# Rule groups that name an attack outright.
ATTACK_GROUPS = frozenset(
    {"attack", "exploit_attempt", "web_shell", "rootkit", "malware", "virustotal"}
)

# Rule groups for routine housekeeping. "ossec" is deliberately absent: Wazuh
# puts rootcheck and port-change alerts in it too.
ROUTINE_GROUPS = frozenset({"dpkg", "yum", "apt", "logrotate", "time_changed"})

AUTH_SUCCESS_GROUPS = frozenset({"authentication_success"})


@dataclass(frozen=True)
class Heuristic:
    name: str
    label: Label
    confidence: float
    reason: str
    matches: Callable[[Alert, TriageContext], bool]


def _groups(alert: Alert) -> set[str]:
    return set(alert.groups)


HEURISTICS: tuple[Heuristic, ...] = (
    Heuristic(
        "attack-group",
        Label.ACTIONABLE,
        0.9,
        "rule group names an attack ({groups})",
        lambda a, ctx: bool(_groups(a) & ATTACK_GROUPS),
    ),
    Heuristic(
        "post-compromise-tactic",
        Label.ACTIONABLE,
        0.8,
        "MITRE tactic {tactics} at level {level}",
        lambda a, ctx: a.level >= 8 and bool(set(a.mitre_tactics) & POST_COMPROMISE_TACTICS),
    ),
    Heuristic(
        "high-level",
        Label.ACTIONABLE,
        0.75,
        "rule level {level} is high severity",
        lambda a, ctx: a.level >= 12,
    ),
    Heuristic(
        "routine-by-known-account",
        Label.BENIGN,
        0.8,
        "routine activity ({groups}) by known account {user}",
        lambda a, ctx: (
            bool(_groups(a) & ROUTINE_GROUPS) and (a.user is None or ctx.is_known_account(a.user))
        ),
    ),
    Heuristic(
        "trusted-login",
        Label.BENIGN,
        0.7,
        "login by known account {user} from trusted network {srcip}",
        lambda a, ctx: (
            bool(_groups(a) & AUTH_SUCCESS_GROUPS)
            and ctx.is_trusted_ip(a.srcip)
            and ctx.is_known_account(a.user)
        ),
    ),
    Heuristic(
        "low-level",
        Label.BENIGN,
        0.6,
        "rule level {level} is informational",
        lambda a, ctx: a.level <= 3,
    ),
)


class RuleBasedClassifier(Classifier):
    """First matching heuristic wins; nothing matching means needs-context."""

    name = "baseline"

    def __init__(
        self,
        context: TriageContext | None = None,
        heuristics: tuple[Heuristic, ...] = HEURISTICS,
    ) -> None:
        self.context = context or TriageContext()
        self.heuristics = heuristics

    def classify(self, alert: Alert) -> Verdict:
        for h in self.heuristics:
            if h.matches(alert, self.context):
                reason = h.reason.format(
                    groups=", ".join(sorted(alert.groups)) or "none",
                    tactics=", ".join(alert.mitre_tactics) or "none",
                    level=alert.level,
                    user=alert.user or "unknown",
                    srcip=alert.srcip or "unknown",
                )
                return Verdict(h.label, reason, h.confidence, f"{self.name}:{h.name}")
        return Verdict(
            Label.NEEDS_CONTEXT,
            "no heuristic matched; an analyst needs more context",
            0.5,
            f"{self.name}:default",
        )

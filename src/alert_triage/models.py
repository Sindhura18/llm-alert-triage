"""Core data types: the alert we read, the label we assign, the verdict we return."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Label(StrEnum):
    """Triage outcome for one alert."""

    ACTIONABLE = "actionable"  # an analyst should act now
    BENIGN = "benign"  # expected activity, close it
    NEEDS_CONTEXT = "needs-context"  # can't decide from the alert alone

    @classmethod
    def parse(cls, value: str) -> Label:
        normalised = value.strip().lower().replace("_", "-").replace(" ", "-")
        try:
            return cls(normalised)
        except ValueError as exc:
            valid = ", ".join(label.value for label in cls)
            raise ValueError(f"unknown label {value!r}; expected one of: {valid}") from exc


@dataclass(frozen=True)
class Alert:
    """The fields of a Wazuh alert that triage cares about.

    ``raw`` keeps the full original document so classifiers that want more
    (for example an LLM prompt) can use it.
    """

    id: str
    rule_id: str
    level: int
    description: str
    groups: tuple[str, ...] = ()
    mitre_ids: tuple[str, ...] = ()
    mitre_tactics: tuple[str, ...] = ()
    agent_name: str = ""
    srcip: str | None = None
    user: str | None = None
    full_log: str = ""
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def from_wazuh(cls, doc: dict[str, Any]) -> Alert:
        """Build an Alert from a Wazuh alert document (as in alerts.json)."""
        rule = doc.get("rule") or {}
        mitre = rule.get("mitre") or {}
        data = doc.get("data") or {}
        agent = doc.get("agent") or {}
        user = data.get("dstuser") or data.get("srcuser") or data.get("user")
        # Logs read by the manager itself (agent 000) name the real host in the
        # syslog header, which Wazuh puts in predecoder.hostname.
        host = str(agent.get("name", ""))
        if str(agent.get("id", "")) in ("", "000"):
            host = str((doc.get("predecoder") or {}).get("hostname") or host)
        return cls(
            id=str(doc.get("id", "")),
            rule_id=str(rule.get("id", "")),
            level=int(rule.get("level", 0)),
            description=str(rule.get("description", "")),
            groups=tuple(rule.get("groups") or ()),
            mitre_ids=tuple(mitre.get("id") or ()),
            mitre_tactics=tuple(mitre.get("tactic") or ()),
            agent_name=host,
            # Suricata alerts relayed by Wazuh keep the eve.json field name.
            srcip=data.get("srcip") or data.get("src_ip"),
            user=user,
            full_log=str(doc.get("full_log", "")),
            raw=doc,
        )

    @classmethod
    def from_json(cls, text: str) -> Alert:
        return cls.from_wazuh(json.loads(text))


@dataclass(frozen=True)
class Verdict:
    """What a classifier decided about one alert, and why."""

    label: Label
    reason: str
    confidence: float = 1.0
    classifier: str = ""

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"confidence must be between 0 and 1, got {self.confidence}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label.value,
            "reason": self.reason,
            "confidence": round(self.confidence, 3),
            "classifier": self.classifier,
        }

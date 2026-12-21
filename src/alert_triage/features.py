"""Turn an alert into model input that generalises across environments.

Raw identifiers (IPs, usernames, hosts) are replaced with what they *mean*
in this estate: ``src_trusted`` / ``src_external``, ``user_admin`` /
``user_service`` / ``user_web`` / ``user_other``. A model trained on these
tokens learns "service account from outside" rather than "deploy from
198.51.100.77", so it transfers to other networks and accounts.
"""

from __future__ import annotations

import re
from datetime import datetime
from functools import lru_cache
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from alert_triage.config import TriageContext
from alert_triage.models import Alert

WEB_ACCOUNTS = frozenset({"www-data", "nginx", "apache", "httpd"})

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
NUMBER = re.compile(r"\b\d+\b")
WORD = re.compile(r"[a-z][a-z0-9_.\-/]*[a-z0-9]|[a-z]")


def level_bucket(level: int) -> str:
    if level <= 3:
        return "level_low"
    if level <= 6:
        return "level_medium"
    if level <= 9:
        return "level_high"
    if level <= 11:
        return "level_severe"
    return "level_critical"


def user_kind(user: str | None, ctx: TriageContext) -> str:
    if not user:
        return "user_none"
    if user in ctx.admin_accounts:
        return "user_admin"
    if user in ctx.service_accounts:
        return "user_service"
    if user in WEB_ACCOUNTS:
        return "user_web"
    if user == "root":
        return "user_root"
    return "user_other"


def src_kind(ip: str | None, ctx: TriageContext) -> str:
    if ctx.is_trusted_ip(ip):
        return "src_trusted"
    if ctx.is_external_ip(ip):
        return "src_external"
    return "src_none"


@lru_cache(maxsize=8)
def _zone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return ZoneInfo("UTC")


def alert_time(alert: Alert) -> datetime | None:
    """When the alert fired, from alerts.json or an indexer export."""
    raw = alert.raw or {}
    if ts := raw.get("timestamp"):
        try:
            # alerts.json: 2026-12-08T06:18:31.123+0000
            return datetime.strptime(ts[:19] + ts[23:28], "%Y-%m-%dT%H:%M:%S%z")
        except (TypeError, ValueError):
            return None
    if ts := raw.get("@timestamp"):
        try:
            # wazuh-alerts-* index: 2022-01-21T00:02:27.000000Z
            return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def hour_kind(alert: Alert, ctx: TriageContext | None = None) -> str:
    """Bucket the alert's local hour (in the estate's time zone)."""
    when = alert_time(alert)
    if when is None:
        return "hour_unknown"
    hour = when.astimezone(_zone(ctx.timezone if ctx else "UTC")).hour
    if 1 <= hour <= 3:
        return "hour_maintenance"
    if hour >= 22 or hour < 7:
        return "hour_night"
    return "hour_day"


def structured_tokens(alert: Alert, ctx: TriageContext) -> list[str]:
    """Categorical facts about the alert, one token each."""
    tokens = [
        f"rule_{alert.rule_id}",
        level_bucket(alert.level),
        src_kind(alert.srcip, ctx),
        user_kind(alert.user, ctx),
        hour_kind(alert, ctx),
    ]
    tokens += [f"group_{g}" for g in alert.groups]
    tokens += [f"tactic_{t.lower().replace(' ', '_')}" for t in alert.mitre_tactics]
    tokens += [f"mitre_{m.lower()}" for m in alert.mitre_ids]
    return tokens


def text_tokens(alert: Alert, ctx: TriageContext) -> list[str]:
    """Words from the description and log line, with identifiers masked."""
    text = f"{alert.description} {alert.full_log}".lower()
    text = IPV4.sub(lambda m: f" {src_kind(m.group(0), ctx)} ", text)
    for value in {alert.user, alert.agent_name} - {None, ""}:
        assert value is not None
        replacement = "agenthost" if value == alert.agent_name else user_kind(value, ctx)
        text = re.sub(rf"\b{re.escape(value.lower())}\b", f" {replacement} ", text)
    text = NUMBER.sub(" ", text)
    return WORD.findall(text)


def to_document(alert: Alert, ctx: TriageContext) -> str:
    """One whitespace-separated string: structured tokens first, then text."""
    return " ".join(structured_tokens(alert, ctx) + text_tokens(alert, ctx))

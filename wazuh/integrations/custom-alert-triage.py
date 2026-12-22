#!/usr/bin/env python3
"""Wazuh integration: send an alert to the alert-triage API, write the verdict back.

integratord runs this once per matching alert with:
    argv[1]  path to a file holding the alert JSON
    argv[2]  api_key from ossec.conf (used as the bearer token; may be empty)
    argv[3]  hook_url from ossec.conf, e.g. http://127.0.0.1:8080/v1/classify

The verdict is sent to the Wazuh analysis queue as a JSON event, so the rules
in alert_triage_rules.xml raise it as a new alert. Standard library only, so
it runs with Wazuh's bundled Python.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import urllib.error
import urllib.request

QUEUE = os.environ.get("ALERT_TRIAGE_QUEUE", "/var/ossec/queue/sockets/queue")
LOG_FILE = os.environ.get("ALERT_TRIAGE_LOG", "/var/ossec/logs/integrations.log")
TIMEOUT = float(os.environ.get("ALERT_TRIAGE_TIMEOUT", "15"))


def log(message: str) -> None:
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(f"custom-alert-triage: {message}\n")
    except OSError:
        print(f"custom-alert-triage: {message}", file=sys.stderr)


def is_own_verdict(alert: dict) -> bool:
    data = alert.get("data") or {}
    groups = (alert.get("rule") or {}).get("groups") or []
    return data.get("integration") == "alert-triage" or "alert_triage" in groups


def classify(alert: dict, url: str, token: str) -> dict:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        url, data=json.dumps(alert).encode(), headers=headers, method="POST"
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.load(resp)


def build_event(alert: dict, result: dict) -> dict:
    rule = alert.get("rule") or {}
    agent = alert.get("agent") or {}
    host = agent.get("name", "")
    if agent.get("id", "000") == "000":
        host = (alert.get("predecoder") or {}).get("hostname") or host
    verdict = {
        **result["triage"],
        "source": {
            "alert_id": alert.get("id", ""),
            "rule_id": str(rule.get("id", "")),
            "rule_level": rule.get("level", 0),
            "description": rule.get("description", ""),
            "agent": agent.get("name", ""),
            "host": host,
        },
    }
    # Which incident the API grouped the alert into, so the rules can raise
    # one loud alert per ticket (alert_triage_rules.xml, 111010-111013).
    incident = result.get("incident")
    if isinstance(incident, dict):
        verdict["incident"] = {
            k: incident.get(k) for k in ("id", "status", "alerts", "label") if k in incident
        }
    return {"integration": "alert-triage", "alert_triage": verdict}


def send_event(event: dict, agent: dict | None) -> None:
    # Same framing as Wazuh's own integrations: "1:<location>:<message>".
    location = "alert-triage"
    if agent and agent.get("id") not in (None, "000"):
        location = (
            f"[{agent.get('id')}] ({agent.get('name')}) {agent.get('ip', 'any')}->alert-triage"
        )
    message = f"1:{location}:{json.dumps(event)}"
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.connect(QUEUE)
        sock.send(message.encode())
    finally:
        sock.close()


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        log("usage: custom-alert-triage <alert_file> <api_key> <hook_url>")
        return 2
    alert_file, token, url = argv[1], argv[2], argv[3]
    with open(alert_file, encoding="utf-8") as fh:
        alert = json.load(fh)
    if is_own_verdict(alert):
        return 0
    try:
        result = classify(alert, url, token)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        log(f"triage API call failed for alert {alert.get('id')}: {exc}")
        return 1
    send_event(build_event(alert, result), alert.get("agent"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

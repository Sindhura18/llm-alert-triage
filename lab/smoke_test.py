"""End-to-end check of the running lab: log line -> Wazuh alert -> triage -> verdict alert.

Fires specific scenarios into the lab's Wazuh manager and waits for the
verdict alerts (rules 111001-111003) that the integration writes back.

    make lab-test
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

COMPOSE = ["docker", "compose", "-f", str(Path(__file__).with_name("compose.yml"))]
TIMEOUT = 90

# scenario -> (rule Wazuh should raise, verdict the triage should give it)
EXPECT = {
    "bruteforce_success": ("110101", "actionable"),
    "web_shell": ("110500", "actionable"),
    "stop_auditing": ("110310", "actionable"),
    "sudo_group_add": ("110301", "actionable"),
    "admin_login": ("5715", "benign"),
    "new_user": ("5902", "needs-context"),
}


def compose(*args: str) -> str:
    return subprocess.run(
        [*COMPOSE, *args], check=True, capture_output=True, text=True, timeout=120
    ).stdout


def verdicts() -> list[dict]:
    raw = compose("exec", "-T", "wazuh", "cat", "/var/ossec/logs/alerts/alerts.json")
    found = []
    for line in raw.splitlines():
        try:
            doc = json.loads(line)
        except json.JSONDecodeError:
            continue
        v = (doc.get("data") or {}).get("alert_triage")
        if isinstance(v, dict):
            found.append(
                {
                    "rule_id": v["source"]["rule_id"],
                    "label": v["label"],
                    "wazuh_rule": doc["rule"]["id"],
                }
            )
    return found


def main() -> int:
    for scenario in EXPECT:
        print(f"firing {scenario}", flush=True)
        compose("run", "--rm", "-T", "traffic", "python3", "/lab/traffic.py", "once", scenario)

    deadline = time.time() + TIMEOUT
    pending = dict(EXPECT)
    seen: list[dict] = []
    while pending and time.time() < deadline:
        seen = verdicts()
        for scenario, (rule_id, label) in list(pending.items()):
            if any(v["rule_id"] == rule_id and v["label"] == label for v in seen):
                print(f"PASS  {scenario}: rule {rule_id} -> {label}")
                del pending[scenario]
        time.sleep(3)

    for scenario, (rule_id, label) in pending.items():
        got = sorted({v["label"] for v in seen if v["rule_id"] == rule_id}) or ["no verdict"]
        print(f"FAIL  {scenario}: expected rule {rule_id} -> {label}, got {', '.join(got)}")
    print(f"{len(seen)} verdict alerts in alerts.json")
    if pending:
        print(f"rules with a verdict: {', '.join(sorted({v['rule_id'] for v in seen}))}")
    return 1 if pending else 0


if __name__ == "__main__":
    sys.exit(main())

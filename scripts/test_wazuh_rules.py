"""Check wazuh/alert_triage_rules.xml in a running Wazuh manager container.

Builds one verdict event per label exactly as the integration script does,
feeds each to wazuh-logtest, and checks which rule fires.

    python3 scripts/test_wazuh_rules.py [container]
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTAINER = sys.argv[1] if len(sys.argv) > 1 else "wazuh"
RULE_MATCH = re.compile(r"id: '(\d+)'\s+level: '(\d+)'")

spec = importlib.util.spec_from_file_location(
    "integration", ROOT / "wazuh" / "integrations" / "custom-alert-triage.py"
)
assert spec and spec.loader
integration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(integration)

SOURCE = {
    "id": "1765190000.1",
    "rule": {"id": "5715", "level": 3, "description": "sshd: authentication success."},
    "agent": {"id": "000", "name": "lab-manager"},
    "predecoder": {"hostname": "lab-01"},
}
# (label, incident status or None for grouping off, expected rule, level)
CASES = [
    ("actionable", None, 111001, 12),
    ("needs-context", None, 111002, 7),
    ("benign", None, 111003, 3),
    ("actionable", "new-ticket", 111012, 12),
    ("actionable", "raised", 111012, 12),
    ("actionable", "in-ticket", 111010, 5),
    ("needs-context", "new-ticket", 111013, 7),
    ("needs-context", "in-ticket", 111011, 4),
    ("benign", "quiet", 111003, 3),
    ("benign", "in-ticket", 111003, 3),
]


def logtest(line: str) -> list[tuple[int, int]]:
    result = subprocess.run(
        ["docker", "exec", "-i", CONTAINER, "/var/ossec/bin/wazuh-logtest"],
        input=line + "\n",
        capture_output=True,
        text=True,
        timeout=120,
    )
    output = result.stdout + result.stderr
    return [(int(r), int(lvl)) for r, lvl in RULE_MATCH.findall(output)]


def main() -> int:
    failed = 0
    for label, status, rule_id, level in CASES:
        result: dict = {"triage": {"label": label, "reason": "test", "confidence": 0.9}}
        if status:
            result["incident"] = {"id": "0a1b2c3d-20261208T101500", "status": status, "alerts": 4}
        event = json.dumps(integration.build_event(SOURCE, result))
        matches = logtest(event)
        # The rule that fired last is the alert Wazuh raises.
        ok = bool(matches) and matches[-1] == (rule_id, level)
        failed += not ok
        name = f"{label}, {status or 'no incident'}"
        print(f"{'PASS' if ok else 'FAIL'}  {name}: expected {rule_id}/{level}, got {matches}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

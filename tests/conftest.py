from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from alert_triage import dataset
from alert_triage.config import TriageContext

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = ROOT / "data" / "eval" / "golden.jsonl"
CONFIG = ROOT / "config" / "triage.toml"


@pytest.fixture
def context() -> TriageContext:
    return TriageContext.load(CONFIG)


@pytest.fixture
def golden() -> list[dataset.LabelledAlert]:
    return dataset.load(GOLDEN)


@pytest.fixture
def ssh_success_doc() -> dict[str, Any]:
    return json.loads(
        """{
      "timestamp": "2026-12-02T09:01:45.000+0000",
      "id": "1764666105.1",
      "rule": {"id": "5715", "level": 3, "description": "sshd: authentication success.",
               "groups": ["syslog", "sshd", "authentication_success"],
               "mitre": {"id": ["T1078"], "tactic": ["Initial Access"]}},
      "agent": {"id": "001", "name": "lab-01", "ip": "192.0.2.11"},
      "data": {"srcip": "203.0.113.5", "dstuser": "alice"},
      "full_log": "Dec  2 09:01:45 lab-01 sshd[1]: Accepted publickey for alice from 203.0.113.5"
    }"""
    )

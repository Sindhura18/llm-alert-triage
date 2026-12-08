"""Load labelled alerts from JSON Lines.

Each line is one object::

    {"id": "...", "label": "actionable", "rationale": "...", "alert": { <Wazuh alert> }}
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from alert_triage.models import Alert, Label


@dataclass(frozen=True)
class LabelledAlert:
    id: str
    label: Label
    rationale: str
    alert: Alert


def iter_jsonl(path: Path | str) -> Iterator[LabelledAlert]:
    with Path(path).open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
                yield LabelledAlert(
                    id=str(record["id"]),
                    label=Label.parse(record["label"]),
                    rationale=str(record.get("rationale", "")),
                    alert=Alert.from_wazuh(record["alert"]),
                )
            except (json.JSONDecodeError, KeyError, ValueError) as exc:
                raise ValueError(f"{path}:{lineno}: {exc}") from exc


def load(path: Path | str) -> list[LabelledAlert]:
    return list(iter_jsonl(path))

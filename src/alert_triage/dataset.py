"""Load labelled alerts from JSON Lines.

Each line is one object::

    {"id": "...", "label": "actionable", "rationale": "...", "alert": { <Wazuh alert> }}

An optional ``weight`` says how many real alerts the example stands for, when
a set keeps a sample of a much larger stream (default 1).
"""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from alert_triage.models import Alert, Label


@dataclass(frozen=True)
class LabelledAlert:
    id: str
    label: Label
    rationale: str
    alert: Alert
    weight: float = 1.0

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> LabelledAlert:
        return cls(
            id=str(record["id"]),
            label=Label.parse(record["label"]),
            rationale=str(record.get("rationale", "")),
            alert=Alert.from_wazuh(record["alert"]),
            weight=float(record.get("weight", 1.0)),
        )


def iter_jsonl(path: Path | str) -> Iterator[LabelledAlert]:
    """Read a ``.jsonl`` file, or a gzipped one ending in ``.gz``."""
    path = Path(path)
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                yield LabelledAlert.from_record(json.loads(line))
            except (json.JSONDecodeError, KeyError, ValueError) as exc:
                raise ValueError(f"{path}:{lineno}: {exc}") from exc


def load(path: Path | str) -> list[LabelledAlert]:
    return list(iter_jsonl(path))

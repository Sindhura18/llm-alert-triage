"""Build labelled sets of real Wazuh alerts from the AIT Alert Data Set (AIT-ADS).

AIT-ADS (Landauer, Skopik and Wurzenberger, 2024) is the output of a real
Wazuh manager, with Suricata alerts relayed through it, reading the logs of
eight simulated small-company networks for four to six days each. Simulated
staff send mail, browse and administer servers; one multi-step attack runs in
each network (scans, WordPress exploitation, a web shell, password cracking,
privilege escalation, DNS exfiltration).

Labels come from the authors' per-alert files, in which each alert carries the
attack phase it fell in (``time_label``) and, where the log line or network flow
behind it was itself labelled as attack activity, the attack step
(``event_label``):

- an attack step -> ``actionable``
- outside every attack phase, no attack step -> ``benign``
- inside an attack phase but not linked to the attack -> left out, because it
  could be either (staff keep working while the attack runs)

The data has no ``needs-context`` ground truth; see docs/real-data.md.

Alerts are very repetitive (one scenario has 14,000 identical "Dovecot
Authentication Success" alerts), so the sets keep at most ``--per-group``
alerts per (scenario, rule, description, label), chosen deterministically, and
give each kept alert a ``weight``: how many alerts it stands for. Four
scenarios go to the evaluation set and the other four to a training set, so
nothing is scored on a network it was trained on.

``--stream`` also writes every labelled evaluation alert, unsampled, to
``ait-eval-stream.jsonl.gz`` for ``alert-triage incidents``, which needs the
alerts as they arrived to group them over time.

    python3 scripts/build_ait_dataset.py            # download (~100 MB) and build
    python3 scripts/build_ait_dataset.py --help

The source data is not in this repository: AIT-ADS is CC BY 4.0, the label
files come from https://github.com/ait-aecid/alert-data-set (GPL-3.0).
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import heapq
import io
import json
import random
import sys
import urllib.request
import zipfile
from collections import Counter, defaultdict, deque
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

SOURCES = {
    "ait_ads.zip": (
        "https://zenodo.org/records/8263181/files/ait_ads.zip?download=1",
        "43db6b1f0996e0024befd617706c50e9",
    ),
    "alerts_csv.zip": (
        "https://raw.githubusercontent.com/ait-aecid/alert-data-set/"
        "5459b57d1cc3ad359172c851104f4e6ed5d595d0/alerts_csv/alerts_csv.zip",
        "288b6650d569c290fb6609a68d866a4d",
    ),
}

EVAL_SCENARIOS = ("russellmitchell", "santos", "shaw", "wardbeck")
TRAIN_SCENARIOS = ("fox", "harrison", "wheeler", "wilson")


def md5(path: Path) -> str:
    digest = hashlib.md5()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(cache: Path) -> None:
    cache.mkdir(parents=True, exist_ok=True)
    for name, (url, checksum) in SOURCES.items():
        path = cache / name
        if not path.exists():
            print(f"downloading {name} ...", file=sys.stderr)
            tmp = path.with_suffix(".part")
            urllib.request.urlretrieve(url, tmp)
            tmp.rename(path)
        if md5(path) != checksum:
            raise SystemExit(f"{path}: checksum mismatch, delete it and run again")


def load_labels(labels_zip: Path, scenario: str) -> dict[tuple[int, str], deque[tuple[str, str]]]:
    """(epoch second, Wazuh rule description) -> labels of the alerts with that key, in order."""
    index: dict[tuple[int, str], deque[tuple[str, str]]] = defaultdict(deque)
    with zipfile.ZipFile(labels_zip) as zf:
        member = next(n for n in zf.namelist() if n.endswith(f"/{scenario}_alerts.txt"))
        with zf.open(member) as raw:
            for row in csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8")):
                name = row["name"]
                if name.startswith("Wazuh: "):
                    name = name.removeprefix("Wazuh: ")
                elif not name.startswith("Suricata: "):
                    continue  # AMiner alerts are not in the Wazuh files
                index[(int(row["time"]), name)].append((row["time_label"], row["event_label"]))
    return index


def label_for(time_label: str, event_label: str) -> str | None:
    if event_label not in ("-", ""):
        return "actionable"
    if time_label == "false_positive":
        return "benign"
    return None


def epoch(doc: dict[str, Any]) -> int:
    return int(datetime.fromisoformat(doc["@timestamp"].replace("Z", "+00:00")).timestamp())


def labelled_alerts(
    ads_zip: Path, labels_zip: Path, scenario: str, stats: Counter[str]
) -> Iterator[tuple[int, str, str, dict[str, Any]]]:
    """(position, label, attack step, alert) for every labelled alert, in file order."""
    index = load_labels(labels_zip, scenario)
    with zipfile.ZipFile(ads_zip) as zf, zf.open(f"{scenario}_wazuh.json") as raw:
        for n, line in enumerate(io.TextIOWrapper(raw, encoding="utf-8")):
            doc = json.loads(line)
            rule = doc.get("rule") or {}
            queue = index.get((epoch(doc), rule.get("description", "")))
            if not queue:
                stats["unmatched"] += 1
                continue
            time_label, event_label = queue.popleft()
            label = label_for(time_label, event_label)
            if label is None:
                stats["ambiguous"] += 1
                continue
            stats[label] += 1
            yield n, label, event_label, doc


def rationale(scenario: str, label: str, event_label: str) -> str:
    if label == "actionable":
        return f"AIT-ADS {scenario}: attack step {event_label}"
    return f"AIT-ADS {scenario}: outside every attack phase"


def build_scenario(
    ads_zip: Path, labels_zip: Path, scenario: str, per_group: int
) -> tuple[list[dict[str, Any]], Counter[str]]:
    stats: Counter[str] = Counter()
    # Per group, a max-heap (by negated hash) of the per_group smallest hashes:
    # a fixed sample, independent of file order, without holding every alert.
    groups: dict[tuple[str, str, str], list[tuple[int, int, str, dict[str, Any]]]] = defaultdict(
        list
    )
    totals: Counter[tuple[str, str, str]] = Counter()
    for n, label, event_label, doc in labelled_alerts(ads_zip, labels_zip, scenario, stats):
        rule = doc.get("rule") or {}
        key = (str(rule.get("id")), str(rule.get("description")), label)
        totals[key] += 1
        h = int(hashlib.sha1(f"{scenario}/{n}".encode()).hexdigest(), 16)
        heap = groups[key]
        if len(heap) < per_group:
            heapq.heappush(heap, (-h, n, event_label, doc))
        elif -h > heap[0][0]:
            heapq.heapreplace(heap, (-h, n, event_label, doc))

    records = []
    for key, heap in groups.items():
        label = key[2]
        weight = totals[key] / len(heap)
        for _, n, event_label, doc in sorted(heap, key=lambda e: e[1]):
            records.append(
                {
                    "id": f"{scenario}-{n}",
                    "label": label,
                    "rationale": rationale(scenario, label, event_label),
                    "weight": round(weight, 3),
                    "alert": doc,
                }
            )
    stats["kept"] = len(records)
    return records, stats


def write(records: list[dict[str, Any]], path: Path, seed: int) -> None:
    random.Random(seed).shuffle(records)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r, separators=(",", ":")) + "\n")


def write_stream(ads_zip: Path, labels_zip: Path, scenarios: tuple[str, ...], path: Path) -> int:
    """Every labelled alert of the scenarios, unsampled, for incident grouping."""
    count = 0
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        for scenario in scenarios:
            stats: Counter[str] = Counter()
            for n, label, event_label, doc in labelled_alerts(ads_zip, labels_zip, scenario, stats):
                record = {
                    "id": f"{scenario}-{n}",
                    "label": label,
                    "rationale": rationale(scenario, label, event_label),
                    "alert": doc,
                }
                fh.write(json.dumps(record, separators=(",", ":")) + "\n")
                count += 1
    return count


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--cache", type=Path, default=Path("data/real/source"), help="downloads")
    p.add_argument("--out", type=Path, default=Path("data/real"), help="output directory")
    p.add_argument("--per-group", type=int, default=20, help="alerts kept per rule and label")
    p.add_argument("--seed", type=int, default=42, help="shuffle seed for the output order")
    p.add_argument(
        "--eval-only", action="store_true", help="skip the training set (four large scenarios)"
    )
    p.add_argument(
        "--stream",
        action="store_true",
        help="also write every labelled evaluation alert, unsampled (for incidents)",
    )
    args = p.parse_args(argv)

    download(args.cache)
    ads, labels = args.cache / "ait_ads.zip", args.cache / "alerts_csv.zip"
    sets = {"ait-eval.jsonl": EVAL_SCENARIOS}
    if not args.eval_only:
        sets["ait-train.jsonl"] = TRAIN_SCENARIOS
    for filename, scenarios in sets.items():
        records: list[dict[str, Any]] = []
        for scenario in scenarios:
            kept, stats = build_scenario(ads, labels, scenario, args.per_group)
            records += kept
            print(
                f"{scenario:<16} actionable {stats['actionable']:>8}  benign {stats['benign']:>8}"
                f"  ambiguous {stats['ambiguous']:>7}  unmatched {stats['unmatched']:>4}"
                f"  kept {stats['kept']:>5}",
                file=sys.stderr,
            )
        write(records, args.out / filename, args.seed)
        print(f"wrote {len(records)} alerts to {args.out / filename}", file=sys.stderr)
    if args.stream:
        path = args.out / "ait-eval-stream.jsonl.gz"
        count = write_stream(ads, labels, EVAL_SCENARIOS, path)
        print(f"wrote {count} alerts to {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

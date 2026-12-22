"""Checks on the evaluation set itself: well-formed, balanced and synthetic."""

import gzip
import ipaddress
import json
import re
from collections import Counter

import pytest
from conftest import GOLDEN

from alert_triage import dataset
from alert_triage.models import Label

# RFC 5737 documentation ranges, plus the unspecified address used in netstat output.
ALLOWED_NETS = [
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")


def test_ids_are_unique(golden):
    ids = [ex.id for ex in golden]
    assert len(ids) == len(set(ids))


def test_every_label_is_well_represented(golden):
    counts = Counter(ex.label for ex in golden)
    assert set(counts) == set(Label)
    assert min(counts.values()) >= 8


def test_every_example_has_a_rationale(golden):
    assert all(len(ex.rationale) > 20 for ex in golden)


def test_only_documentation_ip_addresses():
    text = GOLDEN.read_text()
    for ip in IPV4.findall(text):
        if ip == "0.0.0.0":
            continue
        addr = ipaddress.ip_address(ip)
        assert any(addr in net for net in ALLOWED_NETS), f"non-documentation IP {ip}"


def test_no_email_addresses():
    assert not EMAIL.search(GOLDEN.read_text())


def test_bad_line_reports_location(tmp_path):
    bad = tmp_path / "bad.jsonl"
    good = GOLDEN.read_text().splitlines()[0]
    bad.write_text(good + "\n" + json.dumps({"id": "x", "label": "maybe", "alert": {}}) + "\n")
    with pytest.raises(ValueError, match=r"bad\.jsonl:2"):
        dataset.load(bad)


def test_loads_gzipped_files(tmp_path):
    packed = tmp_path / "golden.jsonl.gz"
    with gzip.open(packed, "wt", encoding="utf-8") as fh:
        fh.write(GOLDEN.read_text())
    assert [ex.id for ex in dataset.load(packed)] == [ex.id for ex in dataset.load(GOLDEN)]

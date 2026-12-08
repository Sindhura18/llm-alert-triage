import ipaddress
import json
import re
from collections import Counter

from alert_triage import synth
from alert_triage.dataset import LabelledAlert
from alert_triage.models import Label

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def test_same_seed_same_output():
    assert synth.generate(50, seed=7) == synth.generate(50, seed=7)
    assert synth.generate(50, seed=7) != synth.generate(50, seed=8)


def test_records_parse_and_cover_every_label_and_scenario():
    records = synth.generate(2000, seed=1)
    examples = [LabelledAlert.from_record(r) for r in records]
    assert Counter(ex.label for ex in examples).keys() == set(Label)
    assert {r["scenario"] for r in records} == {f.__name__ for f, _ in synth.SCENARIOS}


def test_only_documentation_ips():
    text = json.dumps(synth.generate(1000, seed=3))
    for ip in set(IPV4.findall(text)) - {"0.0.0.0"}:
        assert any(ipaddress.ip_address(ip) in net for net in DOC_NETS), ip


def test_label_noise_flips_roughly_that_fraction():
    clean = synth.generate(2000, seed=5)
    noisy = synth.generate(2000, seed=5, label_noise=0.1)
    flipped = sum(1 for r in noisy if r["rationale"].startswith("(noisy label)"))
    assert 120 < flipped < 280
    assert len(clean) == len(noisy)

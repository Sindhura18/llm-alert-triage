"""The lab traffic generator writes well-formed, synthetic log lines."""

import importlib.util
import ipaddress
import re
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "lab" / "traffic.py"
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
SYSLOG = re.compile(r"^[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d lab-[\w-]+ [\w-]+(\[\d+\])?: .+$")
ACCESS = re.compile(r'^[\d.]+ - - \[[^\]]+\] "GET \S+ HTTP/1\.1" \d{3} \d+ "-" "[^"]+"$')


@pytest.fixture
def traffic(tmp_path, monkeypatch):
    monkeypatch.setenv("LAB_LOG_DIR", str(tmp_path))
    monkeypatch.setenv("LAB_SEED", "3")
    spec = importlib.util.spec_from_file_location("traffic", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module.time, "sleep", lambda s: None)
    return module


def test_every_scenario_writes_valid_synthetic_lines(traffic, tmp_path, capsys):
    assert traffic.main(["traffic.py", "burst"]) == 0
    auth = (tmp_path / "auth.log").read_text().splitlines()
    web = (tmp_path / "access.log").read_text().splitlines()
    assert auth and web
    assert all(SYSLOG.match(line) for line in auth), [x for x in auth if not SYSLOG.match(x)]
    assert all(ACCESS.match(line) for line in web), [x for x in web if not ACCESS.match(x)]
    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "\n".join(auth + web)):
        assert any(ipaddress.ip_address(ip) in net for net in DOC_NETS), ip


def test_bruteforce_success_ends_with_login_from_same_ip(traffic, tmp_path):
    assert traffic.main(["traffic.py", "once", "bruteforce_success"]) == 0
    lines = (tmp_path / "auth.log").read_text().splitlines()
    failures = [line for line in lines if "Failed password" in line]
    assert len(failures) >= 8
    ip = re.search(r"from (\S+)", failures[0]).group(1)
    assert "Accepted password" in lines[-1] and f"from {ip} " in lines[-1]


def test_cli_modes(traffic, capsys):
    assert traffic.main(["traffic.py", "list"]) == 0
    assert "bruteforce_success" in capsys.readouterr().out
    assert traffic.main(["traffic.py", "once", "nope"]) == 2

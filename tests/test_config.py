from alert_triage.config import TriageContext


def test_loads_example_config(context):
    assert context.is_trusted_ip("192.0.2.50")
    assert not context.is_trusted_ip("203.0.113.5")
    assert context.is_external_ip("203.0.113.5")
    assert context.is_known_account("deploy")
    assert context.is_known_account("alice")
    assert not context.is_known_account("mallory")


def test_garbage_and_missing_values_are_neither_trusted_nor_external(context):
    for value in (None, "", "not-an-ip"):
        assert not context.is_trusted_ip(value)
        assert not context.is_external_ip(value)
    assert not context.is_known_account(None)


def test_missing_file_gives_empty_context(tmp_path):
    ctx = TriageContext.load(tmp_path / "nope.toml")
    assert ctx.trusted_networks == ()
    assert ctx.is_external_ip("192.0.2.1")


def test_timezone_from_file_and_env(tmp_path, monkeypatch):
    cfg = tmp_path / "t.toml"
    cfg.write_text('[estate]\ntimezone = "Asia/Kolkata"\n')
    assert TriageContext.load(cfg).timezone == "Asia/Kolkata"
    monkeypatch.setenv("TRIAGE_TIMEZONE", "Europe/Berlin")
    assert TriageContext.load(cfg).timezone == "Europe/Berlin"
    assert TriageContext.load(tmp_path / "missing.toml").timezone == "Europe/Berlin"

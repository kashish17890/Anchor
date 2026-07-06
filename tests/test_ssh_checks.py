from anchor.checks import ssh
from anchor.models import Status


def test_root_login_disabled_passes(monkeypatch):
    monkeypatch.setattr(ssh, "read_file", lambda path: "PermitRootLogin no\n")
    result = ssh.SSHRootLoginCheck().run()
    assert result.status == Status.PASS


def test_root_login_enabled_fails(monkeypatch):
    monkeypatch.setattr(ssh, "read_file", lambda path: "PermitRootLogin yes\n")
    result = ssh.SSHRootLoginCheck().run()
    assert result.status == Status.FAIL
    assert result.fixable is True


def test_root_login_unset_warns(monkeypatch):
    monkeypatch.setattr(ssh, "read_file", lambda path: "Port 22\n")
    result = ssh.SSHRootLoginCheck().run()
    assert result.status == Status.WARN


def test_missing_config_is_error(monkeypatch):
    monkeypatch.setattr(ssh, "read_file", lambda path: None)
    result = ssh.SSHRootLoginCheck().run()
    assert result.status == Status.ERROR


def test_password_auth_disabled_passes(monkeypatch):
    monkeypatch.setattr(ssh, "read_file", lambda path: "PasswordAuthentication no\n")
    result = ssh.SSHPasswordAuthCheck().run()
    assert result.status == Status.PASS


def test_password_auth_default_fails(monkeypatch):
    monkeypatch.setattr(ssh, "read_file", lambda path: "Port 22\n")
    result = ssh.SSHPasswordAuthCheck().run()
    assert result.status == Status.FAIL


def test_legacy_protocol_1_is_critical_fail(monkeypatch):
    monkeypatch.setattr(ssh, "read_file", lambda path: "Protocol 1\n")
    result = ssh.SSHProtocolVersionCheck().run()
    assert result.status == Status.FAIL
    assert result.severity.value == "CRITICAL"


def test_max_auth_tries_within_limit_passes(monkeypatch):
    monkeypatch.setattr(ssh, "read_file", lambda path: "MaxAuthTries 3\n")
    result = ssh.SSHMaxAuthTriesCheck().run()
    assert result.status == Status.PASS


def test_max_auth_tries_default_of_6_fails(monkeypatch):
    monkeypatch.setattr(ssh, "read_file", lambda path: "Port 22\n")
    result = ssh.SSHMaxAuthTriesCheck().run()
    assert result.status == Status.FAIL
    assert "6" in result.evidence

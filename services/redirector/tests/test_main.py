"""Điểm vào `python -m nids.redirector`: khởi động worker và báo lỗi khi iptables không dùng được."""
import logging

import pytest

from nids.config import RedirectSettings
from nids.redirector import __main__ as entry
from nids.redirector.firewall import FirewallError


@pytest.fixture(autouse=True)
def no_real_init(monkeypatch):
    monkeypatch.setattr(entry, "init_db", lambda: None)
    monkeypatch.setattr(entry, "setup_logging", lambda level: None)


def test_disabled_auto_redirect_still_runs_worker(monkeypatch):
    monkeypatch.setattr(entry, "get_redirect_settings", lambda: RedirectSettings(enabled=False))
    called = []
    monkeypatch.setattr(entry.Redirector, "start", lambda self: called.append("start"))
    monkeypatch.setattr(entry.Redirector, "run", lambda self: called.append("run"))
    assert entry.main() == 0
    assert called == ["start", "run"]


def test_unusable_iptables_exits_one_with_error(monkeypatch, caplog):
    monkeypatch.setattr(entry, "get_redirect_settings", lambda: RedirectSettings(enabled=True))

    def unavailable(self):
        raise FirewallError("không có iptables")

    monkeypatch.setattr(entry.Redirector, "start", unavailable)
    caplog.set_level(logging.ERROR, logger="nids.redirector")
    assert entry.main() == 1
    assert any("iptables không dùng được" in r.getMessage() for r in caplog.records)
    assert not any(r.exc_info for r in caplog.records)   # không traceback

"""Phối hợp lượt chặn IP thủ công và chuyển hướng tự động."""
from fastapi.testclient import TestClient

from fake_iptables import FakeIptables
from nids.api.main import app
from nids.config import RedirectSettings
from nids.db.repository import EventRepository
from nids.redirector.firewall import BlockFirewall, IptablesFirewall
from nids.redirector.service import Redirector

ATTACKER = "172.28.0.100"
KEY = {"X-API-Key": "secret"}


def alert():
    return EventRepository.save_alert({
        "sid": 1000001, "severity": 1, "source_type": "RULE_ENGINE",
        "src_ip": ATTACKER, "dst_ip": "172.28.0.50", "msg": "SQLi", "protocol": "TCP",
    })


def make(enabled):
    settings = RedirectSettings(enabled=enabled, min_alerts=1)
    fake = FakeIptables()
    worker = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                        block_firewall=BlockFirewall(runner=fake))
    worker.start()
    return worker, fake


def test_manual_block_and_removal_when_auto_redirect_disabled(monkeypatch):
    monkeypatch.setenv("NIDS_API_KEY", "secret")
    client = TestClient(app)
    event = alert()
    worker, fake = make(enabled=False)
    response = client.post("/api/blocks/", headers=KEY, json={"alert_id": event.id})
    assert response.status_code == 200
    request = response.json()
    worker.run_once()

    assert client.get(f"/api/blocks/{request['id']}").json()["status"] == "active"
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", ATTACKER, "-j", "DROP")]
    assert fake.rules_for(ATTACKER) == []
    assert client.get("/api/redirects/").json() == []

    client.post(f"/api/blocks/{request['id']}/remove", headers=KEY)
    worker.run_once()
    assert client.get(f"/api/blocks/{request['id']}").json()["status"] == "removed"
    assert fake.filter_chains["NIDS_BLOCK"] == []
    assert client.get("/api/redirects/").json() == []


def test_removing_drop_keeps_existing_redirect_unchanged(monkeypatch):
    monkeypatch.setenv("NIDS_API_KEY", "secret")
    client = TestClient(app)
    event = alert()
    worker, fake = make(enabled=True)
    worker.run_once()
    redirect = client.get("/api/redirects/").json()
    assert len(redirect) == 1 and redirect[0]["ip"] == ATTACKER
    nat_rules = fake.rules_for(ATTACKER).copy()
    assert len(nat_rules) == 2

    request = client.post("/api/blocks/", headers=KEY, json={"alert_id": event.id}).json()
    worker.run_once()
    assert client.get(f"/api/blocks/{request['id']}").json()["status"] == "active"
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", ATTACKER, "-j", "DROP")]
    assert fake.rules_for(ATTACKER) == nat_rules

    client.post(f"/api/blocks/{request['id']}/remove", headers=KEY)
    worker.run_once()
    assert client.get(f"/api/blocks/{request['id']}").json()["status"] == "removed"
    assert fake.filter_chains["NIDS_BLOCK"] == []
    assert fake.rules_for(ATTACKER) == nat_rules
    assert client.get("/api/redirects/").json() == redirect


def test_disabling_auto_redirect_clears_old_nat_after_restart():
    alert()
    old_worker, fake = make(enabled=True)
    old_worker.run_once()
    assert len(fake.rules_for(ATTACKER)) == 2

    settings = RedirectSettings(enabled=False, min_alerts=1)
    worker = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                        block_firewall=BlockFirewall(runner=fake))
    worker.start()
    worker.run_once()
    assert fake.rules_for(ATTACKER) == []
    client = TestClient(app)
    assert client.get("/api/redirects/").json() == []
    history = client.get("/api/redirects/?active=false").json()
    assert len(history) == 1 and history[0]["removed_at"] is not None


def test_shutdown_and_restart_restore_manual_drop_when_auto_redirect_disabled(monkeypatch):
    monkeypatch.setenv("NIDS_API_KEY", "secret")
    client = TestClient(app)
    event = alert()
    worker, fake = make(enabled=False)
    request = client.post("/api/blocks/", headers=KEY, json={"alert_id": event.id}).json()
    worker.run_once()
    active = client.get(f"/api/blocks/{request['id']}").json()
    assert active["status"] == "active"

    worker.stop()
    assert fake.filter_chains["NIDS_BLOCK"] == []
    assert client.get(f"/api/blocks/{request['id']}").json()["status"] == "pending"

    settings = RedirectSettings(enabled=False, min_alerts=1)
    restarted = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                           block_firewall=BlockFirewall(runner=fake))
    restarted.start()
    restarted.run_once()
    restored = client.get(f"/api/blocks/{request['id']}").json()
    assert restored["status"] == "active"
    assert restored["applied_at"] == active["applied_at"]
    assert restored["expires_at"] == active["expires_at"]
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", ATTACKER, "-j", "DROP")]

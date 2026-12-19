from datetime import datetime, timedelta

from fastapi.testclient import TestClient

from fake_iptables import FakeIptables
from nids.config import RedirectSettings
from nids.db.repository import EventRepository
from nids.redirector.firewall import IptablesFirewall
from nids.redirector.service import Redirector


def create_request(monkeypatch, client, ip="172.28.0.100"):
    monkeypatch.setenv("NIDS_API_KEY", "secret")
    event = EventRepository.save_alert({
        "src_ip": ip, "dst_ip": "172.28.0.50", "msg": "SQLi", "protocol": "TCP",
    })
    response = client.post("/api/blocks/", headers={"X-API-Key": "secret"}, json={"alert_id": event.id})
    assert response.status_code == 200
    return response.json()


def test_redirector_applies_drop_before_accept_and_confirms_active(monkeypatch):
    from nids.api.main import app
    from nids.redirector.firewall import BlockFirewall

    client = TestClient(app)
    request = create_request(monkeypatch, client)
    fake = FakeIptables()
    fake.filter_chains["INPUT"].append(("-j", "ACCEPT"))
    settings = RedirectSettings(enabled=True)
    worker = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                        block_firewall=BlockFirewall(runner=fake))
    worker.start()
    worker.run_once()
    worker.run_once()

    assert fake.filter_chains["INPUT"][0] == ("-j", "NIDS_BLOCK")
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", "172.28.0.100", "-j", "DROP")]
    state = client.get(f"/api/blocks/{request['id']}").json()
    assert state["status"] == "active"
    assert state["applied_at"] is not None


def test_expiry_removes_drop_and_confirms_completion(monkeypatch):
    from nids.api.main import app
    from nids.redirector.firewall import BlockFirewall

    client = TestClient(app)
    request = create_request(monkeypatch, client)
    requested_at = datetime.fromisoformat(request["requested_at"].rstrip("Z"))
    expires_at = datetime.fromisoformat(request["expires_at"].rstrip("Z"))
    assert expires_at - requested_at == timedelta(minutes=10)
    fake = FakeIptables()
    settings = RedirectSettings(enabled=True)
    worker = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                        block_firewall=BlockFirewall(runner=fake))
    worker.start()
    worker.run_once()

    monkeypatch.setattr("nids.redirector.block_service.utc_now", lambda: expires_at)
    worker.run_once()
    assert fake.filter_chains["NIDS_BLOCK"] == []
    state = client.get(f"/api/blocks/{request['id']}").json()
    assert state["status"] == "expired"
    assert state["removed_at"] == request["expires_at"]


def test_expired_pending_request_never_installs_drop(monkeypatch):
    from nids.api.main import app
    from nids.redirector.firewall import BlockFirewall

    client = TestClient(app)
    request = create_request(monkeypatch, client)
    expires_at = datetime.fromisoformat(request["expires_at"].rstrip("Z"))
    monkeypatch.setattr("nids.redirector.block_service.utc_now", lambda: expires_at)
    fake = FakeIptables()
    settings = RedirectSettings(enabled=True)
    worker = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                        block_firewall=BlockFirewall(runner=fake))
    worker.start()
    worker.run_once()

    assert not any("-A" in argv and "DROP" in argv for argv in fake.calls)
    state = client.get(f"/api/blocks/{request['id']}").json()
    assert state["status"] == "expired" and state["applied_at"] is None


def test_apply_failure_is_observable_and_retried(monkeypatch):
    from nids.api.main import app
    from nids.redirector.firewall import BlockFirewall

    client = TestClient(app)
    request = create_request(monkeypatch, client)
    fake = FakeIptables()
    fake.fail_on = lambda argv: argv[3:5] == ["filter", "-A"]
    settings = RedirectSettings(enabled=True)
    worker = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                        block_firewall=BlockFirewall(runner=fake))
    worker.start()
    worker.run_once()

    state = client.get(f"/api/blocks/{request['id']}").json()
    assert state["status"] == "apply_error" and state["last_error"]
    assert state["applied_at"] is None
    fake.fail_on = None
    worker.run_once()
    state = client.get(f"/api/blocks/{request['id']}").json()
    assert state["status"] == "active" and state["last_error"] is None


def test_remove_failure_is_observable_until_confirmed_absent(monkeypatch):
    from nids.api.main import app
    from nids.redirector.firewall import BlockFirewall

    client = TestClient(app)
    request = create_request(monkeypatch, client)
    fake = FakeIptables()
    settings = RedirectSettings(enabled=True)
    worker = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                        block_firewall=BlockFirewall(runner=fake))
    worker.start()
    worker.run_once()
    expires_at = datetime.fromisoformat(request["expires_at"].rstrip("Z"))
    monkeypatch.setattr("nids.redirector.block_service.utc_now", lambda: expires_at)
    fake.fail_on = lambda argv: argv[3:5] == ["filter", "-D"]
    worker.run_once()

    state = client.get(f"/api/blocks/{request['id']}").json()
    assert state["status"] == "remove_error" and state["last_error"]
    assert state["removed_at"] is None
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", "172.28.0.100", "-j", "DROP")]
    fake.fail_on = None
    worker.run_once()
    state = client.get(f"/api/blocks/{request['id']}").json()
    assert state["status"] == "expired" and state["removed_at"]
    assert fake.filter_chains["NIDS_BLOCK"] == []


def test_redirector_revalidates_allowlist_before_applying_drop(monkeypatch):
    from nids.api.main import app
    from nids.redirector.firewall import BlockFirewall

    client = TestClient(app)
    request = create_request(monkeypatch, client)
    fake = FakeIptables()
    settings = RedirectSettings(enabled=True, allowlist=["172.28.0.100"])
    worker = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                        block_firewall=BlockFirewall(runner=fake))
    worker.start()
    worker.run_once()
    assert not any("-A" in argv and "DROP" in argv for argv in fake.calls)
    state = client.get(f"/api/blocks/{request['id']}").json()
    assert state["status"] == "cancelled" and "allowlist" in state["last_error"]

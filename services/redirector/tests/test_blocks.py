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


def test_early_removal_retries_until_drop_is_absent_and_preserves_history(monkeypatch):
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
    url = f"/api/blocks/{request['id']}/remove"
    key = {"X-API-Key": "secret"}
    pending = client.post(url, headers=key).json()
    assert pending["status"] == "remove_pending" and pending["removed_at"] is None
    fake.fail_on = lambda argv: argv[3:5] == ["filter", "-D"]
    worker.run_once()

    failed = client.get(f"/api/blocks/{request['id']}").json()
    assert failed["status"] == "remove_error" and failed["last_error"]
    assert failed["removed_at"] is None
    assert client.post(url, headers=key).json() == failed
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", "172.28.0.100", "-j", "DROP")]
    assert client.get("/api/blocks/?active=true").json() == [failed]
    assert client.get("/api/blocks/?active=false").json() == []

    fake.fail_on = None
    worker.run_once()
    removed = client.get(f"/api/blocks/{request['id']}").json()
    assert removed["status"] == "removed" and removed["last_error"] is None
    assert removed["remove_requested_at"] == pending["remove_requested_at"]
    assert removed["removed_at"] < removed["expires_at"]
    assert fake.filter_chains["NIDS_BLOCK"] == []
    assert client.post(url, headers=key).json() == removed
    assert client.get("/api/blocks/?active=true").json() == []
    assert client.get("/api/blocks/?active=false").json() == [removed]

    new_request = create_request(monkeypatch, client)
    worker.run_once()
    assert new_request["id"] != request["id"]
    assert client.delete(f"/api/alerts/{request['alert_id']}").status_code == 200
    assert client.get("/api/blocks/?active=false").json() == [removed]
    assert client.post(url, headers=key).json() == removed
    worker.run_once()
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", "172.28.0.100", "-j", "DROP")]
    assert client.get(f"/api/blocks/{new_request['id']}").json()["status"] == "active"


def test_remove_requested_during_application_is_not_overwritten(monkeypatch):
    from nids.api.main import app
    from nids.redirector.firewall import BlockFirewall

    client = TestClient(app)
    request = create_request(monkeypatch, client)
    fake = FakeIptables()
    settings = RedirectSettings(enabled=True)
    worker = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                        block_firewall=BlockFirewall(runner=fake))
    worker.start()

    def request_during_add(argv):
        if argv[3:5] == ["filter", "-A"]:
            response = client.post(f"/api/blocks/{request['id']}/remove", headers={"X-API-Key": "secret"})
            assert response.json()["status"] == "remove_pending"
        return False

    fake.fail_on = request_during_add
    worker.run_once()
    state = client.get(f"/api/blocks/{request['id']}").json()
    assert state["status"] == "remove_pending"
    assert state["applied_at"] is not None
    fake.fail_on = None
    worker.run_once()
    assert fake.filter_chains["NIDS_BLOCK"] == []
    assert client.get(f"/api/blocks/{request['id']}").json()["status"] == "removed"


def test_early_remove_of_pending_request_never_installs_drop(monkeypatch):
    from nids.api.main import app
    from nids.redirector.firewall import BlockFirewall

    client = TestClient(app)
    request = create_request(monkeypatch, client)
    client.post(f"/api/blocks/{request['id']}/remove", headers={"X-API-Key": "secret"})
    fake = FakeIptables()
    settings = RedirectSettings(enabled=True)
    worker = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                        block_firewall=BlockFirewall(runner=fake))
    worker.start()
    worker.run_once()
    assert not any("-A" in argv and "DROP" in argv for argv in fake.calls)
    state = client.get(f"/api/blocks/{request['id']}").json()
    assert state["status"] == "removed" and state["applied_at"] is None


def test_reconcile_repairs_lost_drop_and_reordered_jump(monkeypatch):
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
    fake.filter_chains["NIDS_BLOCK"].clear()
    fake.filter_chains["INPUT"].insert(0, ("-j", "ACCEPT"))

    worker.run_once()
    assert fake.filter_chains["INPUT"] == [("-j", "NIDS_BLOCK"), ("-j", "ACCEPT")]
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", "172.28.0.100", "-j", "DROP")]
    assert client.get(f"/api/blocks/{request['id']}").json()["status"] == "active"


def test_reconcile_removes_untracked_and_modified_rules_but_keeps_live_drop(monkeypatch):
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
    fake.filter_chains["NIDS_BLOCK"].extend([
        ("-s", "172.28.0.200", "-j", "DROP"),
        ("-s", "172.28.0.100", "-j", "DROP"),
    ])
    fake.filter_chains["NIDS_BLOCK"].insert(0, ("-j", "ACCEPT"))
    fake.filter_chains["INPUT"].append(("-j", "NIDS_BLOCK"))

    worker.run_once()
    assert fake.filter_chains["INPUT"] == [("-j", "NIDS_BLOCK")]
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", "172.28.0.100", "-j", "DROP")]
    assert client.get(f"/api/blocks/{request['id']}").json()["status"] == "active"


def test_last_update_records_request_and_confirmed_firewall_checks(monkeypatch):
    from nids.api.main import app
    from nids.redirector.firewall import BlockFirewall

    client = TestClient(app)
    request = create_request(monkeypatch, client)
    assert request["updated_at"] == request["requested_at"]
    fake = FakeIptables()
    settings = RedirectSettings(enabled=True)
    worker = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                        block_firewall=BlockFirewall(runner=fake))
    worker.start()
    first_check = datetime.fromisoformat(request["requested_at"].rstrip("Z")) + timedelta(seconds=1)
    monkeypatch.setattr("nids.redirector.block_service.utc_now", lambda: first_check)
    worker.run_once()
    state = client.get(f"/api/blocks/{request['id']}").json()
    assert state["status"] == "active"
    assert datetime.fromisoformat(state["updated_at"].rstrip("Z")) == first_check
    second_check = first_check + timedelta(seconds=2)
    monkeypatch.setattr("nids.redirector.block_service.utc_now", lambda: second_check)
    worker.run_once()
    state = client.get(f"/api/blocks/{request['id']}").json()
    assert datetime.fromisoformat(state["applied_at"].rstrip("Z")) == first_check
    assert datetime.fromisoformat(state["updated_at"].rstrip("Z")) == second_check


def test_shutdown_keeps_live_request_pending_and_restart_restores_only_live_requests(monkeypatch):
    from nids.api.main import app
    from nids.blocking import BlockPolicy
    from nids.redirector.block_service import BlockService
    from nids.redirector.firewall import BlockFirewall

    client = TestClient(app)
    live = create_request(monkeypatch, client)
    to_remove = create_request(monkeypatch, client, ip="172.28.0.101")
    fake = FakeIptables()
    worker = BlockService(BlockFirewall(runner=fake), BlockPolicy([]))
    worker.start()
    worker.run_once()
    original = client.get(f"/api/blocks/{live['id']}").json()
    assert original["status"] == "active"
    client.post(f"/api/blocks/{to_remove['id']}/remove", headers={"X-API-Key": "secret"})

    worker.stop()
    assert fake.filter_chains["NIDS_BLOCK"] == []
    pending = client.get(f"/api/blocks/{live['id']}").json()
    assert pending["status"] == "pending" and pending["removed_at"] is None
    assert pending["applied_at"] == original["applied_at"]
    assert client.get(f"/api/blocks/{to_remove['id']}").json()["status"] == "removed"

    restarted = BlockService(BlockFirewall(runner=fake), BlockPolicy([]))
    restarted.start()
    restarted.run_once()
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", "172.28.0.100", "-j", "DROP")]
    restored = client.get(f"/api/blocks/{live['id']}").json()
    assert restored["status"] == "active"
    assert restored["applied_at"] == original["applied_at"]


def test_database_update_outage_after_firewall_change_is_reconciled(monkeypatch):
    from sqlalchemy import event
    from nids.api.main import app
    import nids.db as db
    from nids.redirector.firewall import BlockFirewall

    client = TestClient(app)
    request = create_request(monkeypatch, client)
    fake = FakeIptables()
    settings = RedirectSettings(enabled=True)
    worker = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                        block_firewall=BlockFirewall(runner=fake))
    worker.start()
    engine = db.SessionLocal.kw["bind"]

    def fail_update(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith("UPDATE BLOCKS"):
            import sqlite3
            raise sqlite3.OperationalError("database unavailable")

    event.listen(engine, "before_cursor_execute", fail_update)
    try:
        worker.run_once()
    finally:
        event.remove(engine, "before_cursor_execute", fail_update)
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", "172.28.0.100", "-j", "DROP")]
    assert client.get(f"/api/blocks/{request['id']}").json()["status"] == "pending"
    worker.run_once()
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", "172.28.0.100", "-j", "DROP")]
    assert client.get(f"/api/blocks/{request['id']}").json()["status"] == "active"

    client.post(f"/api/blocks/{request['id']}/remove", headers={"X-API-Key": "secret"})
    event.listen(engine, "before_cursor_execute", fail_update)
    try:
        worker.run_once()
    finally:
        event.remove(engine, "before_cursor_execute", fail_update)
    assert fake.filter_chains["NIDS_BLOCK"] == []
    assert client.get(f"/api/blocks/{request['id']}").json()["status"] == "remove_pending"
    worker.run_once()
    assert client.get(f"/api/blocks/{request['id']}").json()["status"] == "removed"


def test_filter_listing_failure_and_timeout_are_retried(monkeypatch):
    import subprocess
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
    client.post(f"/api/blocks/{request['id']}/remove", headers={"X-API-Key": "secret"})

    def timeout(argv):
        if argv[3:5] == ["filter", "-S"]:
            raise subprocess.TimeoutExpired(argv, 5)
        return False

    fake.fail_on = timeout
    worker.run_once()
    state = client.get(f"/api/blocks/{request['id']}").json()
    assert state["status"] == "remove_error" and state["last_error"]
    assert state["removed_at"] is None
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", "172.28.0.100", "-j", "DROP")]
    fake.fail_on = None
    worker.run_once()
    assert client.get(f"/api/blocks/{request['id']}").json()["status"] == "removed"
    assert fake.filter_chains["NIDS_BLOCK"] == []


def test_allowlist_added_while_active_cancels_block_on_restart(monkeypatch):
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
    assert fake.filter_chains["NIDS_BLOCK"] == [("-s", "172.28.0.100", "-j", "DROP")]

    protected = RedirectSettings(enabled=True, allowlist=["172.28.0.100"])
    restarted = Redirector(protected, IptablesFirewall(protected.ports, runner=fake),
                           block_firewall=BlockFirewall(runner=fake))
    restarted.start()
    restarted.run_once()
    state = client.get(f"/api/blocks/{request['id']}").json()
    assert state["status"] == "cancelled" and "allowlist" in state["last_error"]
    assert fake.filter_chains["NIDS_BLOCK"] == []

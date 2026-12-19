import time
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import nids.db as database
from nids.db.models import Base
from nids.db.repository import EventRepository

KEY = {"X-API-Key": "secret"}


@pytest.fixture
def client(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    monkeypatch.setenv("NIDS_API_KEY", "secret")
    from nids.api.main import app
    yield TestClient(app)


def save_alert(ip="172.28.0.100", source_type="RULE_ENGINE"):
    return EventRepository.save_alert({
        "timestamp": time.time(), "src_ip": ip, "dst_ip": "172.28.0.50",
        "msg": "SQLi", "classtype": "web-application-attack", "severity": 1,
        "protocol": "TCP", "source_type": source_type,
    })


def test_block_request_is_pending_and_retrievable(client):
    alert = save_alert()
    response = client.post("/api/blocks/", headers=KEY, json={"alert_id": alert.id})
    assert response.status_code == 200
    block = response.json()
    assert block["ip"] == "172.28.0.100"
    assert block["alert_id"] == alert.id
    assert block["status"] == "pending"
    assert block["applied_at"] is None
    assert block["removed_at"] is None
    assert client.get(f"/api/blocks/{block['id']}").json() == block



def test_writes_are_locked_when_key_not_configured(client, monkeypatch):
    alert = save_alert()
    monkeypatch.delenv("NIDS_API_KEY")
    assert client.get("/api/blocks/config").json() == {"write_enabled": False}
    assert client.post("/api/blocks/", headers=KEY, json={"alert_id": alert.id}).status_code == 503


def test_repeat_request_for_ip_reuses_existing_block(client):
    first = save_alert()
    second = save_alert(source_type="AI_ENGINE")
    initial = client.post("/api/blocks/", headers=KEY, json={"alert_id": first.id}).json()
    repeated = client.post("/api/blocks/", headers=KEY, json={"alert_id": second.id}).json()
    assert repeated == initial
    assert client.get("/api/blocks/?ip=172.28.0.100").json() == [initial]
    assert client.get("/api/blocks/?ip=172.28.0.101").json() == []


@pytest.mark.parametrize("source_type", ["RULE_ENGINE", "AI_ENGINE", "ANOMALY", "HONEYPOT"])
def test_creation_from_every_alert_source_preserves_history(client, source_type):
    alert = save_alert(source_type=source_type)
    response = client.post("/api/blocks/", headers=KEY, json={"alert_id": alert.id})
    assert response.status_code == 200
    row = response.json()
    assert row["source_type"] == source_type and row["request_source"] == "manual"
    assert "SQLi" in row["reason"]
    assert client.delete(f"/api/alerts/{alert.id}").status_code == 200
    assert client.get(f"/api/blocks/{row['id']}").json() == row


@pytest.mark.parametrize("headers", [{}, {"X-API-Key": "wrong"}])
def test_block_creation_requires_matching_key(client, headers):
    alert = save_alert()
    assert client.post("/api/blocks/", headers=headers, json={"alert_id": alert.id}).status_code == 401
    assert client.get("/api/blocks/").json() == []


@pytest.mark.parametrize("ip", ["::1", "x", "1.2.3.4; ls", "10.0.0.0/8", "0.0.0.0", "224.0.0.1", "255.255.255.255"])
def test_invalid_ip_is_rejected(client, ip):
    alert = save_alert(ip=ip)
    response = client.post("/api/blocks/", headers=KEY, json={"alert_id": alert.id})
    assert response.status_code == 400
    assert "IPv4" in response.json()["detail"]


@pytest.mark.parametrize("ip", ["127.0.0.2", "172.28.0.1", "172.28.0.10", "172.28.0.20", "172.28.0.30", "172.28.0.50", "192.168.10.2"])
def test_infrastructure_and_configured_allowlist_are_protected(client, monkeypatch, ip):
    from nids.config import SETTINGS
    monkeypatch.setitem(SETTINGS, "redirect", {"allowlist": ["192.168.10.0/24"]})
    alert = save_alert(ip=ip)
    response = client.post("/api/blocks/", headers=KEY, json={"alert_id": alert.id})
    assert response.status_code == 403
    assert "allowlist" in response.json()["detail"]
    assert client.get("/api/blocks/").json() == []


def test_nonexistent_alert_or_block_returns_404(client):
    assert client.post("/api/blocks/", headers=KEY, json={"alert_id": 123}).status_code == 404
    assert client.get("/api/blocks/123").status_code == 404


def test_existing_database_can_create_and_keep_block_history(monkeypatch, tmp_path):
    from nids.api.main import app
    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    old_tables = [table for table in Base.metadata.sorted_tables if table.name != "blocks"]
    Base.metadata.create_all(engine, tables=old_tables)
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    monkeypatch.setenv("NIDS_API_KEY", "secret")
    alert = save_alert()
    database.init_db(max_retries=1, delay=0)
    database.init_db(max_retries=1, delay=0)
    client = TestClient(app)
    response = client.post("/api/blocks/", headers=KEY, json={"alert_id": alert.id})
    assert response.status_code == 200
    assert response.json()["ip"] == "172.28.0.100"
    engine.dispose()


@pytest.mark.parametrize("request_data", [{"alert_id": True}, {"alert_id": -1}, {"alert_id": 1, "ip": "172.28.0.99"}])
def test_block_request_accepts_only_valid_alert_id(client, request_data):
    save_alert()
    assert client.post("/api/blocks/", headers=KEY, json=request_data).status_code == 422
    assert client.get("/api/blocks/").json() == []


def test_concurrent_requests_for_one_ip_return_one_id(monkeypatch, tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from nids.api.main import app

    engine = create_engine(f"sqlite:///{tmp_path / 'blocks.db'}")
    Base.metadata.create_all(engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    monkeypatch.setenv("NIDS_API_KEY", "secret")
    alert_ids = [save_alert().id for _ in range(2)]

    def submit(alert_id):
        return TestClient(app).post("/api/blocks/", headers=KEY, json={"alert_id": alert_id})

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(submit, alert_ids))
    assert [r.status_code for r in responses] == [200, 200]
    assert responses[0].json()["id"] == responses[1].json()["id"]
    assert len(TestClient(app).get("/api/blocks/").json()) == 1
    engine.dispose()


@pytest.mark.parametrize("ttl_minutes", [5, 10, 30, 60])
def test_block_request_accepts_supported_durations_and_reason(client, ttl_minutes):
    alert = save_alert()
    response = client.post("/api/blocks/", headers=KEY, json={
        "alert_id": alert.id, "ttl_minutes": ttl_minutes, "reason": "Xác minh tấn công",
    })
    assert response.status_code == 200
    block = response.json()
    assert datetime.fromisoformat(block["expires_at"]) - datetime.fromisoformat(block["requested_at"]) == timedelta(minutes=ttl_minutes)
    assert "Xác minh tấn công" in block["reason"]
    assert f"#{alert.id}" in block["reason"] and "SQLi" in block["reason"]


@pytest.mark.parametrize("ttl_minutes", [0, -5, 15, 61, "10", 10.0, True, None])
def test_unsupported_duration_is_rejected_before_saving(client, ttl_minutes):
    alert = save_alert()
    response = client.post("/api/blocks/", headers=KEY, json={
        "alert_id": alert.id, "ttl_minutes": ttl_minutes,
    })
    assert response.status_code == 422
    assert client.get("/api/blocks/").json() == []


def test_manual_remove_is_authenticated_idempotent_and_still_open(client, monkeypatch):
    alert = save_alert()
    block = client.post("/api/blocks/", headers=KEY, json={"alert_id": alert.id}).json()
    url = f"/api/blocks/{block['id']}/remove"
    assert client.post(url).status_code == 401
    assert client.post(url, headers={"X-API-Key": "wrong"}).status_code == 401
    monkeypatch.delenv("NIDS_API_KEY")
    assert client.post(url, headers=KEY).status_code == 503
    assert client.get(f"/api/blocks/{block['id']}").json() == block

    monkeypatch.setenv("NIDS_API_KEY", "secret")
    response = client.post(url, headers=KEY)
    assert response.status_code == 200
    state = response.json()
    assert state["status"] == "remove_pending"
    assert state["remove_requested_at"] is not None
    assert state["removed_at"] is None
    assert client.post(url, headers=KEY).json() == state
    assert client.post("/api/blocks/", headers=KEY, json={"alert_id": alert.id}).json() == state
    assert client.get("/api/blocks/?active=true").json() == [state]
    assert client.get("/api/blocks/?active=false").json() == []
    assert client.post("/api/blocks/999/remove", headers=KEY).status_code == 404


def test_management_page_and_confirmation_are_served(client):
    page = client.get("/blocks")
    assert page.status_code == 200 and page.headers["cache-control"] == "no-cache"
    assert "Đang xử lý / Đang chặn" in page.text
    assert "Lịch sử" in page.text
    assert 'id="block-rows"' in page.text
    logs = client.get("/logs").text
    assert 'href="/blocks"' in logs
    assert 'id="block-duration"' in logs
    assert '<option value="10" selected>' in logs


def test_existing_block_history_survives_upgrade(monkeypatch, tmp_path):
    from nids.api.main import app
    engine = create_engine(f"sqlite:///{tmp_path / 'previous.db'}")
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE blocks DROP COLUMN remove_requested_at"))
        conn.execute(text("ALTER TABLE blocks DROP COLUMN updated_at"))
        conn.execute(text(
            "INSERT INTO blocks (id, ip, alert_id, source_type, attack_type, request_source, reason, "
            "requested_at, expires_at, removed_at, status) VALUES "
            "(1, '172.28.0.100', 222, 'RULE_ENGINE', 'SQLi', 'manual', 'Lượt trước', "
            "'2026-01-01 00:00:00', '2026-01-01 00:10:00', '2026-01-01 00:10:00', 'expired')"
        ))
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    database.init_db(max_retries=1, delay=0)
    database.init_db(max_retries=1, delay=0)
    row = TestClient(app).get("/api/blocks/?active=false").json()[0]
    assert row["id"] == 1 and row["alert_id"] == 222
    assert row["status"] == "expired" and row["remove_requested_at"] is None
    assert row["reason"] == "Lượt trước"
    assert row["updated_at"] == row["removed_at"]
    engine.dispose()


def test_block_api_returns_retryable_error_when_database_is_unavailable(client, monkeypatch):
    from sqlalchemy.exc import OperationalError

    alert = save_alert()
    block = client.post("/api/blocks/", headers=KEY, json={"alert_id": alert.id}).json()

    def unavailable():
        raise OperationalError("connect", None, OSError("database unavailable"))

    with monkeypatch.context() as outage:
        outage.setattr(database, "SessionLocal", unavailable)
        responses = [
            client.get("/api/blocks/"),
            client.get(f"/api/blocks/{block['id']}"),
            client.post("/api/blocks/", headers=KEY, json={"alert_id": alert.id}),
            client.post(f"/api/blocks/{block['id']}/remove", headers=KEY),
        ]
        assert all(response.status_code == 503 for response in responses)
        assert all("CSDL" in response.json()["detail"] for response in responses)
    assert client.get(f"/api/blocks/{block['id']}").json() == block
    assert client.post(f"/api/blocks/{block['id']}/remove", headers=KEY).json()["status"] == "remove_pending"

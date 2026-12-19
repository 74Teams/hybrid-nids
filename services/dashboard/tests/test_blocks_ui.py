"""Kiểm thử trình duyệt tùy chọn, cần Playwright và Chromium hoặc NIDS_TEST_BROWSER_EXECUTABLE."""

import os
import socket
import threading
import time
from datetime import datetime, timedelta

import pytest
import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import nids.db as database
from nids.config import RedirectSettings, SETTINGS
from nids.db.models import Base
from nids.db.repository import EventRepository
from nids.redirector.firewall import BlockFirewall, IptablesFirewall
from nids.redirector.service import Redirector
from services.redirector.tests.fake_iptables import FakeIptables


def test_block_management_via_browser_without_redis(monkeypatch, tmp_path):
    playwright = pytest.importorskip("playwright.sync_api")
    from nids.api.main import app

    monkeypatch.setenv("NIDS_API_KEY", "secret")
    monkeypatch.setenv("NIDS_REDIS_HOST", "")
    monkeypatch.setitem(SETTINGS, "redis", {"host": ""})
    engine = create_engine(f"sqlite:///{tmp_path / 'ui.db'}", connect_args={"check_same_thread": False})
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    Base.metadata.create_all(engine)
    alert = EventRepository.save_alert({
        "src_ip": "172.28.0.100", "dst_ip": "172.28.0.50",
        "msg": "SQLi <script>window.injected=true</script>", "protocol": "TCP",
        "classtype": "web-application-attack", "severity": 1,
    })
    fake = FakeIptables()
    settings = RedirectSettings(enabled=True)
    worker = Redirector(settings, IptablesFirewall(settings.ports, runner=fake),
                        block_firewall=BlockFirewall(runner=fake))
    worker.start()

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        base_url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(app, log_level="error", lifespan="off"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 5
            while not server.started and time.monotonic() < deadline and thread.is_alive():
                time.sleep(0.01)
            assert server.started
            with playwright.sync_playwright() as runtime:
                executable = os.environ.get("NIDS_TEST_BROWSER_EXECUTABLE")
                try:
                    browser = runtime.chromium.launch(executable_path=executable, headless=True)
                except playwright.Error:
                    if executable:
                        raise
                    pytest.skip("Chưa cài Chromium cho Playwright")
                try:
                    page = browser.new_page(viewport={"width": 1280, "height": 800})
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.on("dialog", lambda dialog: dialog.accept("secret") if dialog.type == "prompt" else dialog.accept())
                    expect = playwright.expect
                    expect.set_options(timeout=12000)
                    page.goto(f"{base_url}/logs")
                    expect(page.locator("#rows tr")).to_have_count(1)
                    page.locator("#rows tr").first.click()
                    expect(page.locator("#block-ip")).to_be_enabled()
                    page.locator("#block-ip").click()
                    expect(page.locator("#block-duration")).to_have_value("10")
                    page.locator("#block-duration").select_option("30")
                    page.locator("#block-reason").fill("Điều tra thủ công <b>test</b>")
                    page.get_by_role("button", name="Xác nhận chặn").click()
                    expect(page.locator("#block-status")).to_contain_text("Đang chờ thực thi")

                    api = TestClient(app)
                    block = api.get("/api/blocks/").json()[0]
                    assert datetime.fromisoformat(block["expires_at"]) - datetime.fromisoformat(block["requested_at"]) == timedelta(minutes=30)
                    assert "Điều tra thủ công <b>test</b>" in block["reason"]
                    worker.run_once()
                    expect(page.locator("#block-status")).to_contain_text("Đang chặn")
                    page.goto(f"{base_url}/blocks")
                    row = page.locator("#block-rows tr")
                    expect(row).to_contain_text("Đang chặn")
                    expect(row).to_contain_text("Điều tra thủ công <b>test</b>")
                    assert page.evaluate("window.injected") is None

                    row.get_by_role("button", name="Gỡ chặn").click()
                    expect(row).to_contain_text("Chờ gỡ chặn")
                    fake.fail_on = lambda argv: argv[3:5] == ["filter", "-D"]
                    worker.run_once()
                    expect(row).to_contain_text("Lỗi gỡ chặn")
                    expect(row).to_contain_text("DROP có thể còn hiệu lực")
                    row.get_by_role("button", name="Yêu cầu gỡ lại").click()
                    expect(row).to_contain_text("Lỗi gỡ chặn")
                    fake.fail_on = None
                    worker.run_once()
                    expect(page.locator("#empty")).to_be_visible()
                    assert api.delete(f"/api/alerts/{alert.id}").status_code == 200
                    page.get_by_role("link", name="Lịch sử", exact=True).click()
                    expect(row).to_contain_text("Đã gỡ")
                    expect(row).to_contain_text("Điều tra thủ công <b>test</b>")
                    expect(row).to_contain_text(f"#{alert.id}")
                    assert fake.filter_chains["NIDS_BLOCK"] == []
                    assert not errors
                    page.set_viewport_size({"width": 480, "height": 800})
                    expect(page.get_by_role("link", name="Lịch sử", exact=True)).to_be_visible()
                finally:
                    browser.close()
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            engine.dispose()

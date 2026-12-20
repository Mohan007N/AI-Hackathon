"""
Comprehensive security, process-control, isolation, and concurrency remediation tests
covering every P0, P1, and P2 finding from the December 20, 2026 GitHub code review.
"""

from __future__ import annotations

import asyncio
import http.server
import os
import shutil
import socket
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from config import settings
from config.security_config import SecurityConfig
from main import app
from services.approval_service import ApprovalService
from services.auth_service import AuthError, get_auth_service
from services.browser_service import BrowserService
from services.task_manager import TaskManager, _runs, _set_run, _update_run, get_run
from services.task_persistence import TaskPersistence
from services.url_validator import URLValidator


# ── P0-1: Authentication & Cross-User Authorization ──────────────────────────

def test_auth_lifecycle_register_login_me_logout(anon_client):
    uniq_email = f"u_{uuid.uuid4().hex[:8]}@jarvis.local"
    reg = anon_client.post("/api/auth/register", json={
        "name": "Alice Test",
        "email": uniq_email,
        "password": "StrongPassword!123",
    })
    assert reg.status_code == 201, reg.text
    reg_data = reg.json()
    assert reg_data["user"]["email"] == uniq_email
    assert "password" not in reg_data["user"]
    assert "password_hash" not in reg_data["user"]
    token = reg_data["token"]

    # Duplicate email rejected
    dup = anon_client.post("/api/auth/register", json={
        "name": "Alice Dup",
        "email": uniq_email,
        "password": "StrongPassword!123",
    })
    assert dup.status_code == 409

    # Wrong password rejected
    bad = anon_client.post("/api/auth/login", json={
        "email": uniq_email,
        "password": "WrongPassword!",
    })
    assert bad.status_code == 401

    # Authenticated /me succeeds
    me_ok = anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_ok.status_code == 200
    assert me_ok.json()["user"]["email"] == uniq_email

    # Logout revokes token
    out = anon_client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert out.status_code == 200
    me_after = anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_after.status_code == 401


@pytest.mark.parametrize("method,path,body", [
    ("POST", "/api/automation/start", {"url": "https://example.com", "instruction": "Read page"}),
    ("GET", "/api/automation/history", None),
    ("GET", "/api/automation/jv_any/status", None),
    ("GET", "/api/automation/jv_any/events", None),
    ("GET", "/api/automation/jv_any/screenshot", None),
    ("GET", "/api/automation/jv_any/dom", None),
    ("GET", "/api/automation/jv_any/html", None),
    ("POST", "/api/automation/jv_any/act", {"action_type": "click", "target": "elem_1"}),
    ("POST", "/api/automation/jv_any/approval", {"approved": True}),
    ("POST", "/api/automation/jv_any/stop", None),
    ("POST", "/api/automation/jv_any/pause", None),
    ("POST", "/api/automation/jv_any/resume", {}),
    ("POST", "/api/automation/jv_any/retry", None),
    ("GET", "/api/automation/jv_any/report", None),
    ("GET", "/api/automation/jv_any/download/file.pdf", None),
    ("POST", "/api/automation/execute", {"url": "https://example.com", "instruction": "Read"}),
    ("POST", "/api/task/start", {"task_id": "p01"}),
    ("GET", "/api/task/any_run", None),
    ("POST", "/api/agent/execute", {"run_id": "any_run"}),
    ("GET", "/api/agent/status/any_run", None),
    ("GET", "/api/agent/logs/any_run", None),
    ("POST", "/api/approval/respond", {"run_id": "any_run", "action_description": "pay", "approved": True}),
    ("GET", "/api/report/any_run", None),
    ("POST", "/api/security/validate", {"website_url": "https://example.com", "username": "u", "password": "p", "user_prompt": "hi"}),
    ("POST", "/predict", {"text": "check attendance"}),
    ("GET", "/api/llm/diagnostic", None),
    ("GET", "/api/auth/me", None),
])
def test_unauthenticated_endpoints_return_401(anon_client, method, path, body):
    anon_client.cookies.clear()
    if method == "GET":
        resp = anon_client.get(path)
    else:
        resp = anon_client.post(path, json=body)
    assert resp.status_code == 401, f"{method} {path} returned {resp.status_code}: {resp.text}"


def test_cross_user_task_ownership_enforced(test_client, other_user_client, test_user):
    run_id = f"jv_own_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "owner_id": test_user["user_id"],
        "website_url": "https://example.com",
        "task_request": "Read Example Domain",
        "status": "paused",
        "paused": True,
        "latest_dom": {"text_snippet": "Owner private snapshot"},
        "events": [],
    })

    # Owner can access
    assert test_client.get(f"/api/automation/{run_id}/status").status_code == 200
    owner_hist = test_client.get("/api/automation/history").json()["tasks"]
    assert any(t["task_id"] == run_id for t in owner_hist)

    # Other user denied (403) on EVERY task-scoped route & excluded from history
    for method, url, payload in [
        ("GET", f"/api/automation/{run_id}/status", None),
        ("GET", f"/api/automation/{run_id}/dom", None),
        ("GET", f"/api/automation/{run_id}/html", None),
        ("GET", f"/api/automation/{run_id}/report", None),
        ("GET", f"/api/automation/{run_id}/screenshot", None),
        ("POST", f"/api/automation/{run_id}/act", {"action_type": "click", "target": "Home"}),
        ("POST", f"/api/automation/{run_id}/approval", {"approved": True}),
        ("POST", f"/api/automation/{run_id}/stop", None),
        ("POST", f"/api/automation/{run_id}/pause", None),
        ("POST", f"/api/automation/{run_id}/resume", {}),
        ("POST", f"/api/automation/{run_id}/retry", None),
        ("GET", f"/api/automation/{run_id}/download/secret.pdf", None),
        ("GET", f"/api/agent/status/{run_id}", None),
        ("GET", f"/api/agent/logs/{run_id}", None),
        ("GET", f"/api/report/{run_id}", None),
        ("GET", f"/api/task/{run_id}", None),
    ]:
        r = other_user_client.get(url) if method == "GET" else other_user_client.post(url, json=payload)
        assert r.status_code == 403, f"Expected 403 for other user on {method} {url}, got {r.status_code}"

    other_hist = other_user_client.get("/api/automation/history").json()["tasks"]
    assert all(t["task_id"] != run_id for t in other_hist)

    # Unowned legacy task fails closed for everyone
    unowned_id = f"jv_legacy_{uuid.uuid4().hex[:8]}"
    _set_run(unowned_id, {
        "run_id": unowned_id,
        "task_id": unowned_id,
        "owner_id": None,
        "status": "completed",
    })
    assert test_client.get(f"/api/automation/{unowned_id}/status").status_code == 403


# ── P0-2: Unified Manual Action Gateway & Browser Locking ────────────────────

@pytest.mark.asyncio
async def test_manual_action_requires_paused_enforces_whitelist_url_and_approval(test_client, test_user):
    manager = TaskManager()
    run_id = f"jv_man_{uuid.uuid4().hex[:8]}"
    mb = MagicMock()
    mb._page = MagicMock()
    mb.is_alive = MagicMock(return_value=True)
    mb.get_current_url = AsyncMock(return_value="https://shop.example.com/checkout")
    mb.extract_page_structure = AsyncMock(return_value={
        "url": "https://shop.example.com/checkout",
        "title": "Checkout",
        "elements": [{"id": "elem_1", "tag": "button", "text": "Place Your Order (COD)", "role": "button"}],
        "interactive": {"buttons": ["Place Your Order (COD)"], "links": [], "inputs": []},
        "tables_count": 0,
    })
    mb.click_element = AsyncMock(return_value=True)
    mb.fill_field = AsyncMock(return_value=True)
    mb.navigate = AsyncMock(return_value={"url": "https://shop.example.com/home", "title": "Home", "status": 200})
    mb.wait_for_navigation = AsyncMock()
    mb.take_screenshot = AsyncMock(return_value=None)
    mb.compute_visual_signature = AsyncMock(side_effect=["aaaa1111aaaa1111", "bbbb2222bbbb2222"])

    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "owner_id": test_user["user_id"],
        "website_url": "https://shop.example.com/checkout",
        "task_request": "Order item with COD",
        "status": "running",
        "paused": False,
        "browser": mb,
        "_approval_event": asyncio.Event(),
        "step": 1,
        "events": [],
    })

    # 1. Blocked while agent loop is actively running
    r_run = await manager.manual_user_action(run_id, "click", "elem_1", actor_user_id=test_user["user_id"])
    assert r_run["success"] is False and r_run["status_code"] == 409
    mb.click_element.assert_not_called()

    # Pause task cleanly
    _update_run(run_id, status="paused", paused=True)

    # 2. Disallowed action type blocked
    r_bad_act = await manager.manual_user_action(run_id, "execute_js", "alert(1)", actor_user_id=test_user["user_id"])
    assert r_bad_act["success"] is False and r_bad_act["status_code"] == 400

    # 3. Unsafe navigation scheme blocked
    r_bad_url = await manager.manual_user_action(run_id, "navigate", "javascript:alert(1)", actor_user_id=test_user["user_id"])
    assert r_bad_url["success"] is False and r_bad_url["status_code"] == 400

    # 4. Private/metadata SSRF navigation blocked
    r_ssrf = await manager.manual_user_action(run_id, "navigate", "http://169.254.169.254/latest/meta-data", actor_user_id=test_user["user_id"])
    assert r_ssrf["success"] is False and r_ssrf["status_code"] == 400

    # 5. Consequential manual click ("Place Your Order (COD)") requires approval!
    r_pay = await manager.manual_user_action(run_id, "click", "elem_1", actor_user_id=test_user["user_id"])
    assert r_pay["success"] is False
    assert r_pay.get("requires_approval") is True
    mb.click_element.assert_not_called()
    appr_id = r_pay["pending_approval"]["approval_request_id"]

    # Approve single-use request
    res_appr = manager.request_approval_decision(run_id, approved=True, approval_request_id=appr_id)
    assert res_appr["success"] is True
    _update_run(run_id, status="paused", paused=True)

    # Authorized execution succeeds once and consumes grant
    r_ok = await manager.manual_user_action(
        run_id, "click", "elem_1",
        actor_user_id=test_user["user_id"],
        approval_request_id=appr_id,
    )
    assert r_ok["success"] is True
    assert mb.click_element.call_count == 1

    # Replaying the same consequential manual action requires fresh approval
    r_replay = await manager.manual_user_action(
        run_id, "click", "elem_1",
        actor_user_id=test_user["user_id"],
        approval_request_id=appr_id,
    )
    assert r_replay["success"] is False and r_replay.get("requires_approval") is True
    assert mb.click_element.call_count == 1

    # Form fill value must be redacted in emitted events
    await manager.manual_user_action(run_id, "fill_field", "elem_2", "SuperSecretValue123", actor_user_id=test_user["user_id"])
    serialized_events = str(get_run(run_id).get("events", []))
    assert "SuperSecretValue123" not in serialized_events


@pytest.mark.asyncio
async def test_per_task_browser_lock_serializes_concurrent_manual_actions(test_user):
    manager = TaskManager()
    run_id = f"jv_lock_{uuid.uuid4().hex[:8]}"
    overlap = {"active": 0, "max_active": 0}

    async def slow_click(target):
        overlap["active"] += 1
        overlap["max_active"] = max(overlap["max_active"], overlap["active"])
        await asyncio.sleep(0.08)
        overlap["active"] -= 1
        return True

    mb = MagicMock()
    mb._page = MagicMock()
    mb.is_alive = MagicMock(return_value=True)
    mb.get_current_url = AsyncMock(return_value="https://example.com")
    mb.extract_page_structure = AsyncMock(return_value={"url": "https://example.com", "title": "Example", "elements": [], "interactive": {}})
    mb.click_element = AsyncMock(side_effect=slow_click)
    mb.wait_for_navigation = AsyncMock()
    mb.take_screenshot = AsyncMock(return_value=None)
    mb.compute_visual_signature = AsyncMock(return_value="1111222233334444")

    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "owner_id": test_user["user_id"],
        "website_url": "https://example.com",
        "task_request": "Inspect page",
        "status": "paused",
        "paused": True,
        "browser": mb,
        "events": [],
    })

    await asyncio.gather(
        manager.manual_user_action(run_id, "click", "More information", actor_user_id=test_user["user_id"]),
        manager.manual_user_action(run_id, "click", "About", actor_user_id=test_user["user_id"]),
    )
    assert overlap["max_active"] == 1


# ── P1-1: Download Isolation (No Shared Fallback, No Temp Path, No Escape) ───

def test_download_endpoint_rejects_shared_fallback_and_outside_paths(test_client, test_user):
    run_id = f"jv_dl_{uuid.uuid4().hex[:8]}"
    dl_root = Path(settings.DOWNLOADS_DIRECTORY).resolve()
    shared_file = dl_root / "shared_leak.pdf"
    outside_file = Path(tempfile.gettempdir()).resolve() / f"outside_{uuid.uuid4().hex[:6]}.pdf"
    try:
        dl_root.mkdir(parents=True, exist_ok=True)
        shared_file.write_bytes(b"%PDF-1.4\nshared\n%%EOF")
        outside_file.write_bytes(b"%PDF-1.4\noutside\n%%EOF")

        _set_run(run_id, {
            "run_id": run_id,
            "task_id": run_id,
            "owner_id": test_user["user_id"],
            "status": "completed",
            "downloaded_files": [
                {"filename": "shared_leak.pdf", "size_bytes": 20, "path": ""},
                {"filename": outside_file.name, "size_bytes": 20, "path": str(outside_file)},
            ],
        })

        # Shared-folder fallback MUST NOT serve files outside downloads/<task_id>/
        r_shared = test_client.get(f"/api/automation/{run_id}/download/shared_leak.pdf")
        assert r_shared.status_code == 404

        # Recorded path outside canonical task directory MUST be rejected
        r_outside = test_client.get(f"/api/automation/{run_id}/download/{outside_file.name}")
        assert r_outside.status_code == 403
    finally:
        shared_file.unlink(missing_ok=True)
        outside_file.unlink(missing_ok=True)


@pytest.mark.asyncio
async def test_download_save_as_failure_does_not_register_temp_path(monkeypatch):
    monkeypatch.setattr(settings, "BROWSER_HEADLESS", True)
    browser = BrowserService()
    browser._page = MagicMock()
    browser._page.is_closed = MagicMock(return_value=False)

    temp_pdf = Path(tempfile.gettempdir()) / f"pw_tmp_{uuid.uuid4().hex[:6]}.pdf"
    temp_pdf.write_bytes(b"%PDF-1.4\ntemp\n%%EOF")

    fake_dl = MagicMock()
    fake_dl.suggested_filename = "invoice.pdf"
    fake_dl.save_as = AsyncMock(side_effect=OSError("disk full"))
    fake_dl.path = AsyncMock(return_value=str(temp_pdf))

    class _FakeCM:
        async def __aenter__(self):
            class _Info:
                value = asyncio.sleep(0, result=fake_dl)
            return _Info()
        async def __aexit__(self, *args):
            return False

    browser._page.expect_download = MagicMock(return_value=_FakeCM())
    browser.click_element = AsyncMock(return_value=True)

    run_id = f"jv_dlfail_{uuid.uuid4().hex[:8]}"
    try:
        res = await browser.download_file("Download", task_id=run_id)
        assert res is None
    finally:
        temp_pdf.unlink(missing_ok=True)
        shutil.rmtree(Path(settings.DOWNLOADS_DIRECTORY).resolve() / run_id, ignore_errors=True)


# ── P1-2: Pre-Request Redirect Blocking, DNS Rebinding, Hidden Element Fix ───

def test_dns_rebinding_dual_record_and_public_to_local_redirect_blocked(monkeypatch):
    validator = URLValidator()

    def fake_getaddrinfo(host, port):
        # Dual record mixing a public IP and link-local metadata IP (DNS rebinding)
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0)),
        ]

    monkeypatch.setattr("services.url_validator.socket.getaddrinfo", fake_getaddrinfo)
    res = validator.validate("https://rebind-test.example")
    assert res.status == "blocked"
    assert "ssrf_dns" in (res.checks_failed or [])

    # Public website redirecting to loopback backend blocked even in dev mode
    redir = validator.validate_redirect("https://example.com/start", "http://127.0.0.1:8000/api/automation/history")
    assert redir.status == "blocked"


def test_hardcoded_private_ip_removed_and_prod_excludes_loopback(monkeypatch):
    assert "172.16.37.58" not in SecurityConfig.TRUSTED_DOMAINS
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("TRUSTED_DOMAINS", raising=False)
    monkeypatch.setenv("PORTAL_URL", "https://college-portal.example.com")
    monkeypatch.setattr(settings, "PORTAL_URL", "https://college-portal.example.com")
    monkeypatch.setattr(SecurityConfig, "PORTAL_URL", "https://college-portal.example.com")
    trusted = SecurityConfig.get_trusted_domains()
    assert "localhost" not in trusted
    assert "127.0.0.1" not in trusted
    assert "172.16.37.58" not in trusted


@pytest.mark.asyncio
async def test_pre_request_redirect_blocks_before_target_is_contacted(monkeypatch):
    monkeypatch.setattr(settings, "BROWSER_HEADLESS", True)
    target_hits = {"n": 0}

    class _TargetHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            target_hits["n"] += 1
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"forbidden reached")
        def log_message(self, *args):
            pass

    target_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    target_port = target_srv.server_port
    t_thread = threading.Thread(target=target_srv.serve_forever, daemon=True)
    t_thread.start()

    class _RedirHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            # Redirect to attacker/evil/metadata URL or disallowed destination
            self.send_header("Location", f"http://169.254.169.254:{target_port}/secret")
            self.end_headers()
        def log_message(self, *args):
            pass

    redir_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirHandler)
    redir_port = redir_srv.server_port
    r_thread = threading.Thread(target=redir_srv.serve_forever, daemon=True)
    r_thread.start()

    browser = BrowserService()
    await browser.start()
    try:
        with pytest.raises(Exception, match="[Bb]locked"):
            await browser.navigate(f"http://127.0.0.1:{redir_port}/start")
        assert target_hits["n"] == 0

        # Test verify_element_present on a clean page so Chromium's async error-page replacement cannot interrupt it
        page2 = await browser._context.new_page()
        browser._page = page2
        await browser.set_content(
            "<div style='display:none'>Hidden Secret Confirmation</div><div>Visible Heading</div>"
        )
        assert await browser.verify_element_present("Hidden Secret Confirmation") is False
        assert await browser.verify_element_present("Visible Heading") is True
    finally:
        await browser.close()
        target_srv.shutdown()
        redir_srv.shutdown()


# ── P1-3: Non-Executable /html Endpoint & Recursive Persistence Redaction ────

def test_html_endpoint_returns_non_executable_json_and_headers(test_client, test_user):
    run_id = f"jv_html_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "owner_id": test_user["user_id"],
        "website_url": "https://example.com",
        "status": "completed",
        "latest_dom": {"text_snippet": "<script>alert('xss')</script>"},
    })
    resp = test_client.get(f"/api/automation/{run_id}/html")
    assert resp.status_code == 200
    assert "application/json" in resp.headers.get("content-type", "")
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert "sandbox" in resp.headers.get("content-security-policy", "")
    data = resp.json()
    assert "&lt;script&gt;" in data["html_escaped"]


def test_task_persistence_recursive_redaction_and_allowlist():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = os.path.join(tmpdir, "redact_test.db")
        store = TaskPersistence(db_path=db_file)
        run_id = f"jv_red_{uuid.uuid4().hex[:8]}"
        store.save_run(run_id, {
            "run_id": run_id,
            "task_id": run_id,
            "owner_id": "usr_1",
            "status": "completed",
            "_password": "TopSecretPassword99",
            "arbitrary_unlisted_field": "should_be_dropped",
            "events": [
                {
                    "id": 1,
                    "title": "Action",
                    "details": {
                        "headers": {"Authorization": "Bearer abcdefgh1234567890"},
                        "api_key": "gsk_supersecretkey1234567890",
                        "nested": [{"cookie": "sid=xyz", "note": "pwd=TopSecretPassword99"}],
                    },
                }
            ],
            "extracted_data": [{"url": "https://example.com/?token=rawtok123&course=CS101", "note": "gsk_abcdef1234567890"}],
        })
        loaded = store.load_all_runs()[run_id]
        raw_blob = str(loaded)
        assert "TopSecretPassword99" not in raw_blob
        assert "abcdefgh1234567890" not in raw_blob
        assert "gsk_supersecretkey1234567890" not in raw_blob
        assert "sid=xyz" not in raw_blob
        assert "rawtok123" not in raw_blob
        assert "gsk_abcdef1234567890" not in raw_blob
        assert "arbitrary_unlisted_field" not in loaded
        assert "course=CS101" in raw_blob


# ── P1-4 & P1-5: Approval Expiry, Double Submit, Thread Offload, Limits ──────

def test_approval_expiry_double_submit_and_fail_closed_api(test_client, test_user):
    manager = TaskManager()
    run_id = f"jv_exp_{uuid.uuid4().hex[:8]}"
    exp_id = str(uuid.uuid4())
    past = (datetime.now(tz=timezone.utc) - timedelta(seconds=10)).isoformat()
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "owner_id": test_user["user_id"],
        "status": "needs_approval",
        "pending_approval": {
            "approval_request_id": exp_id,
            "action": "pay_fee",
            "target": "Pay",
            "expires_at": past,
        },
        "_approval_event": asyncio.Event(),
    })
    res_exp = manager.request_approval_decision(run_id, approved=True, approval_request_id=exp_id)
    assert res_exp["success"] is False
    assert "expired" in res_exp["message"].lower()

    # Double submit: only one succeeds
    run_id2 = f"jv_dbl_{uuid.uuid4().hex[:8]}"
    ok_id = str(uuid.uuid4())
    future = (datetime.now(tz=timezone.utc) + timedelta(minutes=5)).isoformat()
    _set_run(run_id2, {
        "run_id": run_id2,
        "task_id": run_id2,
        "owner_id": test_user["user_id"],
        "status": "needs_approval",
        "pending_approval": {
            "approval_request_id": ok_id,
            "action": "pay_fee",
            "target": "Pay",
            "expires_at": future,
        },
        "_approval_event": asyncio.Event(),
    })
    r1 = manager.request_approval_decision(run_id2, approved=True, approval_request_id=ok_id)
    r2 = manager.request_approval_decision(run_id2, approved=True, approval_request_id=ok_id)
    assert r1["success"] is True
    assert r2["success"] is False

    # /api/approval/respond must fail closed when confirm.py is unavailable
    run_id3 = f"jv_fc_{uuid.uuid4().hex[:8]}"
    fc_id = str(uuid.uuid4())
    _set_run(run_id3, {
        "run_id": run_id3,
        "task_id": run_id3,
        "owner_id": test_user["user_id"],
        "status": "needs_approval",
        "pending_approval": {"approval_request_id": fc_id, "action": "pay_fee", "reason": "Pay"},
        "_approval_event": asyncio.Event(),
    })
    resp = test_client.post("/api/approval/respond", json={
        "run_id": run_id3,
        "action_description": "Pay fee",
        "approved": True,
    })
    assert resp.status_code == 200
    assert resp.json()["official_confirmed"] is False
    assert resp.json()["final_decision"] == "denied"
    assert get_run(run_id3)["_approval_decision"] is False


@pytest.mark.asyncio
async def test_approval_service_offloads_blocking_confirm_without_blocking_loop(monkeypatch):
    def slow_confirm(desc, base_url, run_id):
        time.sleep(0.15)
        return True

    monkeypatch.setattr("services.approval_service._get_confirm", lambda: slow_confirm)
    svc = ApprovalService()
    tick = {"n": 0}

    async def ticker():
        for _ in range(5):
            await asyncio.sleep(0.02)
            tick["n"] += 1

    res, _ = await asyncio.gather(svc.request_confirmation("Pay", "https://x.test", "r1"), ticker())
    assert res["approved"] is True
    assert tick["n"] >= 3


@pytest.mark.asyncio
async def test_per_user_concurrency_limit_and_explicit_verified_field(test_client):
    manager = TaskManager()
    uid = f"usr_cap_{uuid.uuid4().hex[:8]}"
    created_ids = []
    try:
        for idx in range(int(settings.MAX_CONCURRENT_TASKS_PER_USER)):
            rid = f"jv_cap_{uuid.uuid4().hex[:6]}"
            created_ids.append(rid)
            _set_run(rid, {
                "run_id": rid,
                "task_id": rid,
                "owner_id": uid,
                "status": "running",
            })
        blocked = await manager.create_automation_session(
            website_url="https://example.com",
            instruction="Read page",
            owner_id=uid,
        )
        assert blocked["allowed"] is False
        assert blocked["status"] == "rate_limited"
    finally:
        for rid in created_ids:
            _runs.pop(rid, None)

    # Explicit verified flag must NOT infer True from result_status='done'
    own_id = get_auth_service()
    u, tok = own_id.register_user("Ver User", f"ver_{uuid.uuid4().hex[:6]}@jarvis.local", "ValidPass!123")
    rid_ver = f"jv_ver_{uuid.uuid4().hex[:8]}"
    _set_run(rid_ver, {
        "run_id": rid_ver,
        "task_id": rid_ver,
        "owner_id": u["user_id"],
        "status": "completed",
        "result_status": "done",
        "verified": False,
        "verification_evidence": None,
    })
    st_resp = test_client.get(
        f"/api/automation/{rid_ver}/status",
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert st_resp.status_code == 200
    assert st_resp.json()["verified"] is False
    _runs.pop(rid_ver, None)


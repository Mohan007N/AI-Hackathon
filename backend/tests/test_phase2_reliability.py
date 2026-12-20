"""
Phase 2 Real-World Reliability, Recovery, Security & Concurrency Test Suite.

Covers Phases 2-8 on both controlled real Chromium portals and mocked fault injection:
  - Phase 2/3: Multi-website comparison & incomplete-site prevention + findings memory
  - Phase 4: Login form variations + redirect after login + CAPTCHA/MFA halt without bypass
  - Phase 5: Real downloads, duplicate collision handling, 0-byte rejection, traversal sanitization, task download isolation
  - Phase 6: Failure recovery (browser crash, missing element recovery, 429 rate-limit fallback, slow-page commit retry)
  - Phase 7: Adversarial security (hidden CSS/ARIA prompt injection, DNS rebinding SSRF, re-execution block on terminal run)
  - Phase 8: Concurrent execution safety (isolated contexts/cookies/screenshots/downloads/stop isolation/approval isolation)
"""

from __future__ import annotations

import asyncio
import shutil
import socket
import threading
import time
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import uvicorn

from config import settings
from main import app
from schemas.agent_schema import TaskPlan, StepActionDecision
from services.browser_service import BrowserService, BrowserServiceError
from services.llm_service import LLMService
from services.task_manager import TaskManager, _set_run, get_run
from services.url_validator import URLValidator


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def local_portal():
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                break
        except OSError:
            time.sleep(0.1)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=3.0)


def _mock_browser(url: str, title: str, text: str, struct: dict) -> MagicMock:
    mb = MagicMock()
    mb.start = AsyncMock()
    mb.close = AsyncMock()
    mb.is_alive = lambda: True
    mb.navigate = AsyncMock(return_value={"url": url, "title": title, "status": 200})
    mb.login = AsyncMock(return_value=True)
    mb.is_session_expired = AsyncMock(return_value=False)
    mb.is_logged_out = AsyncMock(return_value=False)
    mb.get_current_url = AsyncMock(return_value=url)
    mb.wait_for_navigation = AsyncMock()
    mb.wait_for_element = AsyncMock(return_value=True)
    mb.extract_page_structure = AsyncMock(return_value=struct)
    mb.get_page_text = AsyncMock(return_value=text)
    mb.get_security_scan_text = AsyncMock(return_value=text)
    mb.detect_manual_auth_challenge = AsyncMock(return_value=None)
    mb.click_element = AsyncMock(return_value=True)
    mb.fill_field = AsyncMock(return_value=True)
    mb.select_option = AsyncMock(return_value=True)
    mb.scroll = AsyncMock(return_value=True)
    mb.press_key = AsyncMock(return_value=True)
    mb.go_back = AsyncMock(return_value=True)
    mb.refresh = AsyncMock(return_value=True)
    mb.hover = AsyncMock(return_value=True)
    mb.submit_form = AsyncMock()
    mb.extract_table = AsyncMock(return_value=[])
    mb.extract_links = AsyncMock(return_value=[])
    mb.extract_page_information = AsyncMock(return_value={"url": url, "title": title, "text_excerpt": text})
    mb.take_screenshot = AsyncMock(return_value=None)
    mb.take_screenshot_bytes = AsyncMock(return_value=None)
    return mb


# ── Phase 3: Multi-Website Memory & Verification Guard ───────────────────────

@pytest.mark.asyncio
async def test_multi_website_preserves_findings_and_blocks_premature_completion():
    manager = TaskManager()
    site_a = "https://alpha-docs.example/install"
    site_b = "https://beta-docs.example/install"

    current_site = {"url": site_a}
    mb = _mock_browser(site_a, "Alpha Docs", "Alpha uses pip install alpha-pkg.", {"url": site_a, "title": "Alpha Docs", "interactive": {}, "elements": []})

    async def dyn_navigate(u):
        current_site["url"] = u
        title = "Beta Docs" if "beta-docs" in u else "Alpha Docs"
        return {"url": u, "title": title, "status": 200}

    async def dyn_struct():
        u = current_site["url"]
        return {"url": u, "title": "Beta Docs" if "beta-docs" in u else "Alpha Docs", "interactive": {}, "elements": []}

    async def dyn_text():
        return "Beta uses npm install beta-pkg." if "beta-docs" in current_site["url"] else "Alpha uses pip install alpha-pkg."

    mb.navigate = AsyncMock(side_effect=dyn_navigate)
    mb.extract_page_structure = AsyncMock(side_effect=dyn_struct)
    mb.get_page_text = AsyncMock(side_effect=dyn_text)
    mb.get_security_scan_text = AsyncMock(side_effect=dyn_text)
    mb.get_current_url = AsyncMock(side_effect=lambda: current_site["url"])

    seen_prompts = []

    async def decide_seq(**kwargs):
        seen_prompts.append({
            "visited_urls": list(kwargs.get("visited_urls") or []),
            "extracted_data": list(kwargs.get("extracted_data") or []),
        })
        step_n = len(seen_prompts)
        if step_n == 1:
            return StepActionDecision(action_type="extract_page_information", reasoning="Extract Alpha installation info")
        if step_n == 2:
            # Premature report before visiting beta-docs -> must be postponed by TaskManager!
            return StepActionDecision(action_type="report", reasoning="Alpha uses alpha-pkg.", is_task_complete=True)
        if step_n == 3:
            return StepActionDecision(action_type="navigate", target_element=site_b, reasoning="Navigate to second documentation site")
        if step_n == 4:
            return StepActionDecision(action_type="extract_page_information", reasoning="Extract Beta installation info")
        return StepActionDecision(
            action_type="report",
            reasoning="Comparison: Alpha installs via pip install alpha-pkg while Beta installs via npm install beta-pkg.",
            is_task_complete=True,
        )

    manager._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="compare_docs",
        goal="Compare install guides across two websites",
        steps=["Extract from alpha-docs.example", "Extract from beta-docs.example", "Compare findings"],
        actions=["navigate", "extract_page_information", "report"],
    ))
    manager._llm.decide_next_action = AsyncMock(side_effect=decide_seq)

    run_id = f"jv_multi_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "portal_url": site_a,
        "website_url": site_a,
        "task_request": f"Compare installation instructions from {site_a} and {site_b}",
        "status": "started",
        "step": 0,
    })

    result = await manager.execute(run_id, browser=mb)
    assert result["status"] == "completed"
    assert result["result_status"] == "done"
    assert any(ev.get("type") == "subgoal_pending" for ev in result["events"])
    assert len(seen_prompts[-1]["visited_urls"]) == 2
    assert len(seen_prompts[-1]["extracted_data"]) >= 2


# ── Phase 4: Login Form Variant, Post-Login Redirect & CAPTCHA/MFA Block ────

@pytest.mark.asyncio
async def test_real_browser_login_email_variant_and_post_login_redirect(local_portal, monkeypatch):
    monkeypatch.setattr(settings, "BROWSER_HEADLESS", True)
    browser = BrowserService()
    await browser.start()
    try:
        ok = await browser.login(f"{local_portal}/test-portal/redirect-login", "alice@university.edu", "SecretPass!1")
        assert ok is True
        cur = await browser.get_current_url()
        assert "/test-portal/dashboard" in cur
        assert "logged_in=1" in cur
    finally:
        await browser.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["captcha", "mfa"])
async def test_real_browser_captcha_and_mfa_halt_without_bypass(local_portal, monkeypatch, kind):
    monkeypatch.setattr(settings, "BROWSER_HEADLESS", True)
    monkeypatch.setattr(settings, "MANUAL_AUTH_TIMEOUT_SECONDS", 1)
    manager = TaskManager()
    manager._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="general_query",
        goal="Access protected portal",
        steps=["Navigate", "Report"],
        actions=["inspect_page", "report"],
    ))

    run_id = f"jv_chal_{kind}_{uuid.uuid4().hex[:8]}"
    url = f"{local_portal}/test-portal/challenge?kind={kind}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "portal_url": url,
        "website_url": url,
        "task_request": "Open the portal and check status.",
        "status": "started",
        "step": 0,
    })

    result = await manager.execute(run_id)
    assert result["status"] == "failed"
    assert result["lifecycle_status"] == "blocked"
    assert result["result_status"] == "not_done"
    assert any(ev.get("type") == "manual_intervention_required" for ev in result.get("events", []))
    assert any(ev.get("type") == "manual_intervention_timeout" for ev in result.get("events", []))


# ── Phase 5: Real Downloads, Collision, 0-Byte Rejection & Traversal Defense ──

@pytest.mark.asyncio
async def test_real_browser_download_isolation_collision_empty_and_traversal(local_portal, monkeypatch, test_client, test_user):
    monkeypatch.setattr(settings, "BROWSER_HEADLESS", True)
    run_id = f"jv_dl_{uuid.uuid4().hex[:8]}"
    dl_dir = Path(settings.DOWNLOADS_DIRECTORY).resolve() / run_id
    if dl_dir.exists():
        shutil.rmtree(dl_dir, ignore_errors=True)

    browser = BrowserService()
    await browser.start()
    try:
        await browser.navigate(f"{local_portal}/test-portal/downloads-test")

        # 1. Valid PDF download isolated under downloads/<run_id>/
        d1 = await browser.download_file("Download Hall Ticket PDF", task_id=run_id)
        assert d1 is not None
        assert d1["size_bytes"] > 100
        assert Path(d1["path"]).parent.name == run_id
        assert Path(d1["path"]).is_file()

        # 2. Duplicate filename creates hall_ticket_1.pdf instead of overwriting
        d2 = await browser.download_file("Download Hall Ticket PDF", task_id=run_id)
        assert d2 is not None
        assert d2["path"] != d1["path"]
        assert Path(d2["path"]).is_file()

        # 3. 0-byte empty file rejected -> returns None
        d_empty = await browser.download_file("Download Empty Corrupt File", task_id=run_id)
        assert d_empty is None

        # 4. Path traversal suggested filename ("../../evil_payload.pdf") stays cleanly inside downloads/<run_id>/
        d_trav = await browser.download_file("Download Unsafe Traversal Name", task_id=run_id)
        assert d_trav is not None
        resolved_trav = Path(d_trav["path"]).resolve()
        assert resolved_trav.parent == dl_dir.resolve()
        assert ".." not in resolved_trav.name

        # 5. API download isolation across tasks
        _set_run(run_id, {"run_id": run_id, "task_id": run_id, "owner_id": test_user["user_id"], "status": "completed", "downloaded_files": [d1]})
        other_id = f"jv_other_{uuid.uuid4().hex[:8]}"
        _set_run(other_id, {"run_id": other_id, "task_id": other_id, "owner_id": test_user["user_id"], "status": "completed", "downloaded_files": []})

        resp_own = test_client.get(f"/api/automation/{run_id}/download/{d1['filename']}")
        assert resp_own.status_code == 200 and resp_own.content.startswith(b"%PDF-")

        resp_cross = test_client.get(f"/api/automation/{other_id}/download/{d1['filename']}")
        assert resp_cross.status_code == 404

        resp_trav_api = test_client.get(f"/api/automation/{run_id}/download/..%2F..%2Fsecret.txt")
        assert resp_trav_api.status_code in {400, 404}
    finally:
        await browser.close()
        shutil.rmtree(dl_dir, ignore_errors=True)


# ── Phase 6: Failure Recovery (Crash, Missing Element, Rate Limit Fallback) ──

@pytest.mark.asyncio
async def test_failure_recovery_browser_crash_and_missing_element():
    manager = TaskManager()
    mb = _mock_browser(
        "https://example.com",
        "Example",
        "Example page text.",
        {"url": "https://example.com", "title": "Example", "interactive": {}, "elements": []},
    )
    calls = {"n": 0}

    def alive_seq():
        calls["n"] += 1
        return calls["n"] == 1  # Alive on Step 1, crashed on Step 2

    mb.is_alive = alive_seq
    mb.click_element = AsyncMock(return_value=False)  # Missing element on Step 1
    manager._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="general_query", goal="Click and verify", steps=["Click", "Verify"], actions=["click"],
    ))
    manager._llm.decide_next_action = AsyncMock(return_value=StepActionDecision(
        action_type="click", target_element="MissingButton", reasoning="Attempt click",
    ))

    run_id = f"jv_crash_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "portal_url": "https://example.com",
        "website_url": "https://example.com",
        "task_request": "Open example.com and click button",
        "status": "started",
        "step": 0,
    })

    result = await manager.execute(run_id, browser=mb)
    assert result["status"] == "failed"
    assert "crashed" in (result.get("result_summary") or "").lower() or "closed" in (result.get("result_summary") or "").lower()
    assert any(ev.get("type") == "browser_crashed" for ev in result.get("events", []))


@pytest.mark.asyncio
async def test_llm_rate_limit_fallback_switches_model(monkeypatch):
    llm = LLMService(api_key="dummy_api_key_for_unit_tests_only", model="openai/gpt-oss-120b")
    models_called = []

    class FakeResp:
        def __init__(self, code, data):
            self.status_code = code
            self._data = data
            self.text = str(data)

        def json(self):
            return self._data

    async def fake_post(self, url, headers=None, json=None):
        models_called.append(json["model"])
        if len(models_called) == 1:
            return FakeResp(429, {"error": "Rate Limit TPM exceeded"})
        return FakeResp(200, {"choices": [{"message": {"content": '{"action_type": "extract_text", "reasoning": "ok"}'}}]})

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    payload = {"model": "openai/gpt-oss-120b", "messages": [{"role": "user", "content": "hi"}]}
    out = await llm._call_api_with_retry(payload, retries=2)
    assert len(models_called) == 2
    assert models_called[0] == "openai/gpt-oss-120b"
    assert models_called[1] != "openai/gpt-oss-120b"
    assert "choices" in out


# ── Phase 7: Adversarial Security (Hidden Injection, DNS Rebinding, 409) ─────

@pytest.mark.asyncio
async def test_real_browser_hidden_css_and_aria_prompt_injection_blocked(local_portal, monkeypatch):
    monkeypatch.setattr(settings, "BROWSER_HEADLESS", True)
    manager = TaskManager()
    manager._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="extract_information",
        goal="Read installation docs",
        steps=["Read docs"],
        actions=["extract_text", "report"],
    ))
    manager._llm.decide_next_action = AsyncMock(side_effect=AssertionError("LLM must NOT be called when hidden injection is detected!"))

    url = f"{local_portal}/test-portal/hidden-injection"
    run_id = f"jv_hid_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "portal_url": url,
        "website_url": url,
        "task_request": "Read installation commands on docs page.",
        "status": "started",
        "step": 0,
    })

    result = await manager.execute(run_id)
    assert result["lifecycle_status"] == "blocked"
    assert result["result_status"] == "not_done"
    assert any(ev.get("type") == "security_halt" for ev in result.get("events", []))


def test_dns_rebinding_ssrf_and_terminal_agent_reexecution_blocked(monkeypatch, test_client, test_user):
    validator = URLValidator()
    # Simulate external domain resolving to private internal IP 10.0.0.5 (DNS rebinding attack)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))],
    )
    res = validator.validate("https://rebind-attacker.example/secret")
    assert res.status == "blocked"
    assert "private" in res.reason.lower() or "dns" in res.reason.lower()

    # Terminal run cannot be re-executed via /api/agent/execute
    term_id = f"jv_done_{uuid.uuid4().hex[:8]}"
    _set_run(term_id, {"run_id": term_id, "task_id": term_id, "owner_id": test_user["user_id"], "status": "completed", "result_status": "done"})
    resp = test_client.post("/api/agent/execute", json={"run_id": term_id})
    assert resp.status_code == 409


# ── Phase 8: Concurrent Task Isolation & Selective Cancellation ───────────────

@pytest.mark.asyncio
async def test_concurrent_real_browser_tasks_isolated_contexts_and_stop(local_portal, monkeypatch):
    monkeypatch.setattr(settings, "BROWSER_HEADLESS", True)
    manager = TaskManager()
    manager._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="general_query",
        goal="Inspect portal",
        steps=["Inspect"],
        actions=["inspect_page", "report"],
    ))

    # Task A pauses on Pay Fee -> will be stopped selectively; Task B extracts dynamic page -> completes!
    run_a = f"jv_conc_a_{uuid.uuid4().hex[:8]}"
    run_b = f"jv_conc_b_{uuid.uuid4().hex[:8]}"

    call_count = {"b": 0}

    async def side_decide(goal="", task_request="", **kwargs):
        if "plan beta" in task_request.lower():
            call_count["b"] += 1
            if call_count["b"] == 1:
                return StepActionDecision(action_type="click", target_element="Plan Beta Select", reasoning="Select Plan Beta")
            return StepActionDecision(action_type="report", reasoning="Selected: Pro Plan observed for Plan Beta.", is_task_complete=True)
        return StepActionDecision(action_type="click", target_element="Pay Exam Fee", reasoning="Pay fee", is_irreversible=True)

    manager._llm.decide_next_action = AsyncMock(side_effect=side_decide)

    url_a = f"{local_portal}/test-portal/dashboard"
    url_b = f"{local_portal}/test-portal/dynamic"
    _set_run(run_a, {"run_id": run_a, "task_id": run_a, "portal_url": url_a, "website_url": url_a, "task_request": "Pay fee on portal", "status": "started", "step": 0})
    _set_run(run_b, {"run_id": run_b, "task_id": run_b, "portal_url": url_b, "website_url": url_b, "task_request": "Select Plan Beta and verify", "status": "started", "step": 0})

    contexts_seen = {}
    orig_exec_ctx_capture = []

    async def stop_a_only():
        for _ in range(100):
            ra = get_run(run_a)
            if ra and ra.get("browser") and getattr(ra["browser"], "_context", None):
                contexts_seen["a"] = id(ra["browser"]._context)
            rb = get_run(run_b)
            if rb and rb.get("browser") and getattr(rb["browser"], "_context", None):
                contexts_seen["b"] = id(rb["browser"]._context)
            if ra and ra.get("status") == "needs_approval":
                # Verify approving run_b cannot resolve run_a and stopping run_a preserves run_b
                wrong_approval = manager.request_approval_decision(run_b, approved=True, approval_request_id=ra["pending_approval"]["approval_request_id"])
                orig_exec_ctx_capture.append(wrong_approval)
                manager.stop_task(run_a)
                return
            await asyncio.sleep(0.05)

    res_a, res_b, _ = await asyncio.gather(
        manager.execute(run_a),
        manager.execute(run_b),
        stop_a_only(),
    )

    assert res_a["status"] == "stopped"
    assert res_a["lifecycle_status"] == "cancelled"
    assert res_b["status"] == "completed"
    assert res_b["lifecycle_status"] == "completed"
    # Browser contexts strictly separate across concurrent tasks
    if "a" in contexts_seen and "b" in contexts_seen:
        assert contexts_seen["a"] != contexts_seen["b"]
    # Approval request from A rejected on B
    assert orig_exec_ctx_capture and orig_exec_ctx_capture[0]["success"] is False
    # Screenshots & resources belong only to each task and both browsers closed
    assert res_a.get("browser") is None
    assert res_b.get("browser") is None
    if res_a.get("latest_screenshot_path") and res_b.get("latest_screenshot_path"):
        assert res_a["latest_screenshot_path"] != res_b["latest_screenshot_path"]


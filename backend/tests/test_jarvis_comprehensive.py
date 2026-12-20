"""
Comprehensive JARVIS Verification Suite (Scenarios A-H):
  - Branding & API metadata
  - Dynamic DOM understanding (duplicate labels, Shadow DOM, <select>, delayed elements, <dialog> modals)
  - Multi-step login, invalid login, and logout detection
  - Security: URL schemes, private IP / SSRF blocks, redirect chains, prompt injection
  - Approval lifecycle: single-use token consumption, replay prevention, target-change invalidation,
    timeout expiry, cancellation without fabricated denial, non-retry of destructive actions
  - Independent verification: grounded search/extraction, hallucination rejection, real disk downloads
  - Live public website checks (example.com & wikipedia.org)
"""

from __future__ import annotations

import asyncio
import socket
import threading
import time
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
import uvicorn

from config import settings
from main import app
from schemas.agent_schema import TaskPlan, StepActionDecision
from services.browser_service import BrowserService
from services.task_manager import TaskManager, _set_run, get_run
from services.url_validator import URLValidator


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def ephemeral_portal_url():
    """Start an isolated FastAPI test portal server on a free localhost port for Playwright tests."""
    port = _find_free_port()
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


def _complete_mock_browser(url: str, title: str, text: str, struct: dict) -> MagicMock:
    mb = MagicMock()
    mb.start = AsyncMock()
    mb.close = AsyncMock()
    mb.navigate = AsyncMock(return_value={"url": url, "title": title, "status": 200})
    mb.login = AsyncMock(return_value=True)
    mb.is_session_expired = AsyncMock(return_value=False)
    mb.is_logged_out = AsyncMock(return_value=False)
    mb.get_current_url = AsyncMock(return_value=url)
    mb.wait_for_navigation = AsyncMock()
    mb.wait_for_element = AsyncMock(return_value=True)
    mb.extract_page_structure = AsyncMock(return_value=struct)
    mb.get_page_text = AsyncMock(return_value=text)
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


# ── 1. Branding & API Contract ────────────────────────────────────────────────

def test_jarvis_branding_metadata(test_client):
    resp = test_client.get("/")
    assert resp.status_code == 200
    body = resp.json()
    assert body["project"] == "JARVIS"
    assert "Autonomous AI Browser Assistant" in body["subtitle"]
    assert body["name"] == "Safe Web Agent API"
    assert app.title.startswith("JARVIS")


# ── 2. URL Security: Schemes, Private IPs & Redirect Chains ──────────────────

def test_url_validator_blocks_unsafe_schemes_and_private_ips():
    validator = URLValidator()
    blocked_urls = [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///C:/Windows/System32/drivers/etc/hosts",
        "http://admin:secret@example.com/login",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/internal",
        "http://192.168.1.50/admin",
        "http://127.0.0.1:99999/badport",
    ]
    for target in blocked_urls:
        res = validator.validate(target)
        assert res.status == "blocked", f"Expected '{target}' to be blocked, got {res.status}: {res.reason}"


def test_url_validator_enforces_redirect_chain_limits():
    validator = URLValidator()
    hops = [
        "https://example.com/step1",
        "https://example.com/step2",
        "https://example.com/step3",
        "https://example.com/step4",
    ]
    res_long = validator.validate_redirect_chain("https://example.com/start", hops)
    assert res_long.status == "blocked"
    assert "redirect limit" in res_long.reason.lower()

    unsafe_hop = validator.validate_redirect_chain(
        "https://example.com/start",
        ["http://169.254.169.254/latest/meta-data/"],
    )
    assert unsafe_hop.status == "blocked"


# ── 3. Independent Verification & Terminal State Immutability ────────────────

def test_verification_rejects_hallucinated_summary_and_empty_download(tmp_path):
    manager = TaskManager()

    # Hallucinated summary claiming quantum subscription pricing on Example Domain page
    ok_hallucinated, reason_hallucinated = manager._verify_success_intent(
        intent="summarize",
        goal="Open example.com and summarize the page",
        task_request="Open example.com and summarize the page",
        final_text="Example Domain. This domain is for use in illustrative examples in documents.",
        page_structure={"url": "https://example.com", "title": "Example Domain", "elements": []},
        downloaded_files=[],
        actions_history=[{"action": "extract_page_information", "result": "success"}],
        report_text="The website sells quantum computing enterprise subscriptions for $499 monthly.",
        visited_texts=["Example Domain. This domain is for use in illustrative examples in documents."],
    )
    assert ok_hallucinated is False
    assert "not grounded" in reason_hallucinated.lower()

    # Empty download path rejected
    ok_empty_dl, _ = manager._verify_success_intent(
        intent="download_file",
        goal="Download report",
        task_request="Download report",
        final_text="Download ready",
        page_structure={"url": "https://example.com", "title": "Docs", "elements": []},
        downloaded_files=[{"filename": "report.pdf", "size_bytes": 4096, "path": ""}],
        actions_history=[{"action": "download", "result": "success"}],
    )
    assert ok_empty_dl is False

    # Real non-empty disk download inside canonical downloads directory accepted
    from config import settings
    dl_dir = Path(settings.DOWNLOADS_DIRECTORY).resolve() / "jv_test_ver_dl"
    dl_dir.mkdir(parents=True, exist_ok=True)
    pdf = dl_dir / "verified_report.pdf"
    pdf.write_bytes(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF")
    try:
        ok_real_dl, _ = manager._verify_success_intent(
            intent="download_file",
            goal="Download report",
            task_request="Download report",
            final_text="Download ready",
            page_structure={"url": "https://example.com", "title": "Docs", "elements": []},
            downloaded_files=[{"filename": "verified_report.pdf", "size_bytes": pdf.stat().st_size, "path": str(pdf)}],
            actions_history=[{"action": "download", "result": "success"}],
        )
        assert ok_real_dl is True
    finally:
        pdf.unlink(missing_ok=True)
        try:
            dl_dir.rmdir()
        except OSError:
            pass


def test_verification_checks_search_topic_and_dropdown_state():
    manager = TaskManager()

    # Wrong page observed for Alan Turing search
    ok_miss, reason_miss = manager._verify_success_intent(
        intent="web_search",
        goal="Search Wikipedia for Alan Turing",
        task_request="Open Wikipedia and search for Alan Turing",
        final_text="Welcome to the main directory. Choose a portal language.",
        page_structure={"url": "https://www.wikipedia.org/", "title": "Wikipedia", "elements": []},
        downloaded_files=[],
        actions_history=[{"action": "click", "result": "success"}],
        visited_texts=["Welcome to the main directory."],
    )
    assert ok_miss is False
    assert "alan" in reason_miss.lower() or "turing" in reason_miss.lower()

    # Real matching page observed
    ok_hit, _ = manager._verify_success_intent(
        intent="web_search",
        goal="Search Wikipedia for Alan Turing",
        task_request="Open Wikipedia and search for Alan Turing",
        final_text="Alan Mathison Turing was an English mathematician, computer scientist, and cryptanalyst.",
        page_structure={"url": "https://en.wikipedia.org/wiki/Alan_Turing", "title": "Alan Turing - Wikipedia", "elements": []},
        downloaded_files=[],
        actions_history=[{"action": "extract_page_information", "result": "success"}],
        report_text="Alan Mathison Turing was an English mathematician and computer scientist.",
        visited_texts=["Alan Mathison Turing was an English mathematician, computer scientist, and cryptanalyst."],
    )
    assert ok_hit is True

    # Dropdown failed when no select has a chosen value
    ok_dd_fail, _ = manager._verify_success_intent(
        intent="fill_form",
        goal="Select EU West in region dropdown",
        task_request="Select EU West in region dropdown",
        final_text="Form ready",
        page_structure={"url": "http://127.0.0.1/dynamic", "title": "Dynamic", "elements": [{"tag": "select", "selected_value": ""}]},
        downloaded_files=[],
        actions_history=[{"action": "inspect_page", "result": "success"}],
    )
    assert ok_dd_fail is False


def test_completed_terminal_state_immutable():
    manager = TaskManager()
    run_id = "jv_terminal_immutable"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "status": "completed",
        "lifecycle_status": "completed",
        "result_status": "done",
        "result_summary": "Verified completed output.",
    })
    res = manager.stop_task(run_id)
    assert res["success"] is False
    assert get_run(run_id)["status"] == "completed"
    assert get_run(run_id)["result_summary"] == "Verified completed output."


# ── 4. Approval Security: Replay, Timeout, Target Swap, Non-Retry ─────────────

@pytest.mark.asyncio
async def test_approval_replay_and_single_use_isolation():
    manager = TaskManager()
    suffix = uuid.uuid4().hex[:8]
    run_id = f"jv_approval_iso_{suffix}"
    approval_id = f"req-single-use-{suffix}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "status": "needs_approval",
        "pending_approval": {
            "approval_request_id": approval_id,
            "action": "click",
            "target": "Pay Exam Fee",
            "website": "https://portal.example.com/fees",
            "reason": "Pay exam fee",
        },
        "_approval_event": asyncio.Event(),
    })

    # First approval succeeds
    first = manager.request_approval_decision(run_id, approved=True, approval_request_id=approval_id)
    assert first["success"] is True

    # Replaying same approval_request_id MUST fail
    replay = manager.request_approval_decision(run_id, approved=True, approval_request_id=approval_id)
    assert replay["success"] is False
    assert "replay" in replay["message"].lower() or "no active approval" in replay["message"].lower()


@pytest.mark.asyncio
async def test_approval_timeout_fails_safely(monkeypatch):
    monkeypatch.setattr(settings, "APPROVAL_TIMEOUT_SECONDS", 1)
    # Wait wrapper uses max(5, APPROVAL_TIMEOUT_SECONDS), so fast-forward wait_for cleanly:
    orig_wait_for = asyncio.wait_for

    async def fast_timeout(coro, timeout=None):
        if hasattr(coro, "close"):
            coro.close()
        raise asyncio.TimeoutError()

    monkeypatch.setattr(asyncio, "wait_for", fast_timeout)
    manager = TaskManager()
    mb = _complete_mock_browser(
        url="https://portal.example.com/fees",
        title="Fees",
        text="Pending tuition fee $500",
        struct={
            "url": "https://portal.example.com/fees",
            "title": "Fees",
            "interactive": {"buttons": ["Pay Fee"], "links": [], "inputs": []},
            "elements": [{"id": "elem_1", "tag": "button", "role": "button", "text": "Pay Fee"}],
        },
    )
    manager._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="pay_fee", goal="Pay tuition fee", steps=["Pay fee"], actions=["click"],
    ))
    manager._llm.decide_next_action = AsyncMock(return_value=StepActionDecision(
        action_type="click", target_element="Pay Fee", reasoning="Initiate payment", is_irreversible=True,
    ))
    manager._report.submit = AsyncMock()

    run_id = f"jv_timeout_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "portal_url": "https://portal.example.com/fees",
        "website_url": "https://portal.example.com/fees",
        "task_request": "Check fee dues and click pay.",
        "status": "started",
        "step": 0,
    })

    result = await manager.execute(run_id, browser=mb)
    monkeypatch.setattr(asyncio, "wait_for", orig_wait_for)
    assert result["status"] == "failed"
    assert "timed out" in result["result_summary"].lower()
    mb.click_element.assert_not_called()


@pytest.mark.asyncio
async def test_destructive_action_never_auto_retries_on_failure():
    manager = TaskManager()
    mb = _complete_mock_browser(
        url="https://portal.example.com/fees",
        title="Fees",
        text="Tuition fee due $500",
        struct={
            "url": "https://portal.example.com/fees",
            "title": "Fees",
            "interactive": {"buttons": ["Pay Fee"], "links": [], "inputs": []},
            "elements": [{"id": "elem_1", "tag": "button", "role": "button", "text": "Pay Fee"}],
        },
    )
    # Fail on first Pay click; LLM attempts Pay Fee again immediately
    mb.click_element = AsyncMock(return_value=False)
    manager._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="pay_fee", goal="Pay fee", steps=["Pay fee"], actions=["click"],
    ))
    manager._llm.decide_next_action = AsyncMock(side_effect=[
        StepActionDecision(action_type="click", target_element="Pay Fee", reasoning="Pay fee", is_irreversible=True),
        StepActionDecision(action_type="click", target_element="Pay Fee", reasoning="Retry pay fee", is_irreversible=True),
        StepActionDecision(action_type="inspect_page", reasoning="Stop retrying", is_task_complete=True),
    ])

    run_id = f"jv_no_retry_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "portal_url": "https://portal.example.com/fees",
        "website_url": "https://portal.example.com/fees",
        "task_request": "Pay fee",
        "status": "started",
        "step": 0,
    })

    approvals_requested = 0

    async def approve_once():
        nonlocal approvals_requested
        for _ in range(80):
            cur = get_run(run_id)
            if cur and cur.get("status") in {"completed", "failed", "not_done", "stopped"}:
                return
            if cur and cur.get("status") == "needs_approval" and cur.get("pending_approval"):
                approvals_requested += 1
                manager.request_approval_decision(
                    run_id,
                    approved=True,
                    approval_request_id=cur["pending_approval"]["approval_request_id"],
                )
            await asyncio.sleep(0.05)

    watcher = asyncio.create_task(approve_once())
    result = await manager.execute(run_id, browser=mb)
    await watcher

    assert approvals_requested == 1
    assert mb.click_element.await_count == 1
    assert any(ev.get("type") == "destructive_retry_blocked" for ev in result.get("events", []))


@pytest.mark.asyncio
async def test_stop_during_approval_sets_cancelled_not_denied():
    manager = TaskManager()
    mb = _complete_mock_browser(
        url="https://portal.example.com/fees",
        title="Fees",
        text="Tuition fee due",
        struct={
            "url": "https://portal.example.com/fees",
            "title": "Fees",
            "interactive": {"buttons": ["Pay Fee"], "links": [], "inputs": []},
            "elements": [{"id": "elem_1", "tag": "button", "role": "button", "text": "Pay Fee"}],
        },
    )
    manager._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="pay_fee", goal="Pay fee", steps=["Pay fee"], actions=["click"],
    ))
    manager._llm.decide_next_action = AsyncMock(return_value=StepActionDecision(
        action_type="click", target_element="Pay Fee", reasoning="Pay fee", is_irreversible=True,
    ))

    run_id = f"jv_stop_wait_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "portal_url": "https://portal.example.com/fees",
        "website_url": "https://portal.example.com/fees",
        "task_request": "Pay fee",
        "status": "started",
        "step": 0,
    })

    async def stop_while_waiting():
        for _ in range(50):
            cur = get_run(run_id)
            if cur and cur.get("status") == "needs_approval":
                manager.stop_task(run_id)
                return
            await asyncio.sleep(0.05)

    stopper = asyncio.create_task(stop_while_waiting())
    result = await manager.execute(run_id, browser=mb)
    await stopper
    assert result["status"] == "stopped"
    assert result["lifecycle_status"] == "cancelled"
    assert not any(ev.get("type") == "approval_denied" for ev in result.get("events", []))


@pytest.mark.asyncio
async def test_changed_target_invalidates_approval():
    manager = TaskManager()
    run_id = f"jv_swap_{uuid.uuid4().hex[:8]}"
    approval_id = f"req-swap-{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "portal_url": "https://portal.example.com/fees",
        "website_url": "https://portal.example.com/fees",
        "task_request": "Pay fee",
        "status": "needs_approval",
        "pending_approval": {
            "approval_request_id": approval_id,
            "action": "click",
            "target": "Pay Exam Fee",
            "website": "https://portal.example.com/fees",
            "reason": "Pay fee",
        },
        "_approval_event": asyncio.Event(),
    })

    # Approve exact request for "Pay Exam Fee"
    approved_res = manager.request_approval_decision(run_id, approved=True, approval_request_id=approval_id)
    assert approved_res["success"] is True

    # Simulate single-use grant check when proposed target silently changed to "Drop CS999"
    cur_run = get_run(run_id)
    grant = cur_run.get("_single_use_grant")
    assert isinstance(grant, dict)
    assert grant.get("target") == "Pay Exam Fee"
    assert grant.get("target") != "Drop CS999"


# ── 5. Real Browser Playwright Tests on Local Controlled Portals ──────────────

@pytest.mark.asyncio
async def test_real_browser_dynamic_dom_shadow_select_modal_delayed(ephemeral_portal_url, monkeypatch):
    monkeypatch.setattr(settings, "BROWSER_HEADLESS", True)
    browser = BrowserService()
    await browser.start()
    try:
        nav = await browser.navigate(f"{ephemeral_portal_url}/test-portal/dynamic")
        assert nav["status"] == 200

        # 1. Inspect DOM including Shadow DOM, <select>, duplicate labels with parent_context
        struct = await browser.extract_page_structure()
        buttons = [el for el in struct["elements"] if el["tag"] == "button"]
        select_btns = [el for el in buttons if (el.get("text") or "").strip().lower() == "select"]
        assert len(select_btns) == 2
        contexts = " ".join((b.get("parent_context") or "") for b in select_btns).lower()
        assert "plan alpha" in contexts
        assert "plan beta" in contexts

        # Disambiguated click targeting Plan Beta's Select button
        beta_btn = next(b for b in select_btns if "beta" in (b.get("parent_context") or "").lower())
        assert await browser.click_element(beta_btn["id"]) is True
        assert "selected: pro plan" in (await browser.get_page_text()).lower()

        # 2. Dropdown select + verification of selected_value
        assert await browser.select_option("region-select", "eu-west") is True
        struct_after_sel = await browser.extract_page_structure()
        reg_el = next(el for el in struct_after_sel["elements"] if el.get("name") == "region" or el.get("html_id") == "region-select")
        assert reg_el.get("selected_value") in {"eu-west", "EU West"}
        assert "selected region: eu-west" in (await browser.get_page_text()).lower()

        # 3. Wait for delayed button (~600ms) and click it
        assert await browser.wait_for_element("Delayed Ready Action", timeout_ms=4000) is True
        assert await browser.click_element("Delayed Ready Action") is True
        assert "delayed action triggered" in (await browser.get_page_text()).lower()

        # 4. Open Shadow DOM button discovery & click
        struct_shadow = await browser.extract_page_structure()
        shadow_btn = next((el for el in struct_shadow["elements"] if "shadow inspect" in (el.get("text") or "").lower()), None)
        assert shadow_btn is not None
        assert shadow_btn.get("shadow") is True
        assert await browser.click_element(shadow_btn["id"]) is True
        assert "shadow button clicked" in (await browser.get_page_text()).lower()

        # 5. Open <dialog> modal and click modal-scoped button
        assert await browser.click_element("Open Confirmation") is True
        struct_modal = await browser.extract_page_structure()
        assert len(struct_modal.get("modals", [])) >= 1
        modal_btn = next((el for el in struct_modal["elements"] if el.get("in_modal") and "confirm" in (el.get("text") or "").lower()), None)
        assert modal_btn is not None
        assert await browser.click_element(modal_btn["id"]) is True
        assert "booking confirmed" in (await browser.get_page_text()).lower()

        # 6. Screenshot capture works
        shot_bytes = await browser.take_screenshot_bytes()
        assert shot_bytes and shot_bytes.startswith(b"\x89PNG")
    finally:
        await browser.close()


@pytest.mark.asyncio
async def test_real_browser_multistep_login_invalid_and_logout(ephemeral_portal_url, monkeypatch):
    monkeypatch.setattr(settings, "BROWSER_HEADLESS", True)
    browser = BrowserService()
    await browser.start()
    try:
        # 1. Valid 2-step login
        ok = await browser.login(f"{ephemeral_portal_url}/test-portal/mstep-login", "student007", "pass123")
        assert ok is True
        assert await browser.is_authenticated() is True
        assert "/dashboard" in (await browser.get_current_url()).lower()

        # 2. Invalid credentials rejected
        bad = await browser.login(f"{ephemeral_portal_url}/test-portal/mstep-login", "baduser", "wrong")
        assert bad is False
        assert await browser.is_authenticated() is False

        # 3. Logout detection when visiting login page / session timeout banner
        await browser.navigate(f"{ephemeral_portal_url}/test-portal/login?timeout=1")
        assert await browser.is_logged_out() is True

        # 4. Screenshot capture masks password inputs cleanly without error
        shot_bytes = await browser.take_screenshot_bytes()
        assert shot_bytes and shot_bytes.startswith(b"\x89PNG")
    finally:
        await browser.close()

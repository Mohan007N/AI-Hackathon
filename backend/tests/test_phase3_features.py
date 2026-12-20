"""
JARVIS Phase 3 Tests — Human-in-the-Loop Auth Pause/Resume, Dependency Planning,
Intelligent Failure Recovery, Visual Geometry/Diffs, Reports & Safe Resumability.
"""

from __future__ import annotations

import asyncio
import json
import socket
import sqlite3
import tempfile
import threading
import time
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
import uvicorn

from config import settings
from main import app
from schemas.agent_schema import StepActionDecision, SubGoal, TaskPlan
from services.browser_service import BrowserService
from services.task_manager import TaskManager, _persistence, _set_run, get_run
from services.task_persistence import TaskPersistence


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


@pytest.mark.asyncio
async def test_real_browser_manual_auth_pause_and_resume_with_verification(local_portal, monkeypatch, test_client, test_user):
    monkeypatch.setattr(settings, "BROWSER_HEADLESS", True)
    monkeypatch.setattr(settings, "MANUAL_AUTH_TIMEOUT_SECONDS", 25)

    from routes.automation_routes import _manager as route_mgr
    orig_parse = route_mgr._llm.parse_task_request
    orig_decide = route_mgr._llm.decide_next_action

    route_mgr._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="general_query",
        goal="Inspect student dashboard after verification",
        steps=["Navigate", "Extract dashboard info"],
        actions=["inspect_page", "report"],
    ))

    def decide_after_resume(**kwargs):
        info = kwargs.get("current_page_info", {})
        txt = info.get("text_snippet", "")
        return StepActionDecision(
            action_type="report",
            reasoning=f"Verified portal content: {txt[:120]}",
            is_task_complete=True,
        )

    route_mgr._llm.decide_next_action = AsyncMock(side_effect=decide_after_resume)

    run_id = f"jv_hitl_{uuid.uuid4().hex[:8]}"
    chal_url = f"{local_portal}/test-portal/challenge?kind=captcha"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "owner_id": test_user["user_id"],
        "portal_url": chal_url,
        "website_url": chal_url,
        "task_request": "Complete verification and inspect portal dashboard.",
        "status": "started",
        "step": 0,
    })

    exec_task = asyncio.create_task(route_mgr.execute(run_id))
    try:
        # 1. Wait for pause state while browser remains open
        for _ in range(100):
            r = get_run(run_id)
            if r and r.get("status") == "waiting_manual_auth":
                break
            await asyncio.sleep(0.1)

        paused_run = get_run(run_id)
        assert paused_run["status"] == "waiting_manual_auth"
        assert paused_run["lifecycle_status"] == "waiting_for_manual_auth"
        assert paused_run["paused"] is True
        assert paused_run["browser_resumable"] is True
        assert paused_run["browser"].is_alive() is True
        first_pid = paused_run["manual_intervention"]["pause_request_id"]

        # 2. Premature Resume before completing challenge must NOT assume success
        res_early = test_client.post(f"/api/automation/{run_id}/resume", json={"pause_request_id": first_pid})
        assert res_early.status_code == 200

        # Wait until it re-pauses with a new pause_request_id
        second_pid = None
        for _ in range(80):
            r2 = get_run(run_id)
            mi = r2.get("manual_intervention")
            if r2.get("status") == "waiting_manual_auth" and mi and mi.get("pause_request_id") != first_pid:
                second_pid = mi["pause_request_id"]
                break
            await asyncio.sleep(0.1)
        assert second_pid is not None
        assert any(ev.get("type") == "manual_intervention_incomplete" for ev in get_run(run_id).get("events", []))

        # 3. Duplicate replay of already-consumed pause_request_id must fail cleanly (409)
        res_dup = test_client.post(f"/api/automation/{run_id}/resume", json={"pause_request_id": first_pid})
        assert res_dup.status_code == 409

        # 4. User manually completes verification in the live Chromium window (navigate to dashboard)
        await paused_run["browser"]._page.goto(f"{local_portal}/test-portal/dashboard")

        # 5. Click Resume -> verifies page, resumes same browser session, completes task!
        res_ok = test_client.post(f"/api/automation/{run_id}/resume", json={"pause_request_id": second_pid})
        assert res_ok.status_code == 200

        final_run = await asyncio.wait_for(exec_task, timeout=15)
        assert final_run["status"] == "completed"
        assert final_run["result_status"] == "done"
        assert any(ev.get("type") == "manual_intervention_resumed" for ev in final_run.get("events", []))
        assert final_run["browser_resumable"] is False
    finally:
        if not exec_task.done():
            exec_task.cancel()
        route_mgr._llm.parse_task_request = orig_parse
        route_mgr._llm.decide_next_action = orig_decide


@pytest.mark.asyncio
async def test_user_pause_resume_and_cancel_controls(test_client, test_user):
    from routes.automation_routes import _manager as route_mgr
    orig_parse = route_mgr._llm.parse_task_request
    orig_decide = route_mgr._llm.decide_next_action

    mock_browser = MagicMock()
    mock_browser.is_alive = MagicMock(return_value=True)
    mock_browser.start = AsyncMock()
    mock_browser.navigate = AsyncMock(return_value={"url": "https://example.com", "title": "Example", "status": 200})
    mock_browser.extract_page_structure = AsyncMock(return_value={
        "url": "https://example.com", "title": "Example", "text_snippet": "Example Domain",
        "elements": [{"id": "elem_1", "tag": "a", "text": "More info"}],
        "interactive": {"links": ["More info"], "buttons": [], "inputs": []}, "tables_count": 0, "tables": [],
    })
    mock_browser.get_page_text = AsyncMock(return_value="Example Domain informative text")
    mock_browser.get_security_scan_text = AsyncMock(return_value="Example Domain informative text")
    mock_browser.get_current_url = AsyncMock(return_value="https://example.com")
    mock_browser.take_screenshot = AsyncMock(return_value=None)
    mock_browser.detect_manual_auth_challenge = AsyncMock(return_value=None)
    mock_browser.is_session_expired = AsyncMock(return_value=False)
    mock_browser.is_logged_out = AsyncMock(return_value=False)
    mock_browser.wait_for_navigation = AsyncMock()
    mock_browser.close = AsyncMock()

    step_counter = {"n": 0}

    async def slow_decide(**kwargs):
        step_counter["n"] += 1
        await asyncio.sleep(0.15)
        if step_counter["n"] == 1:
            return StepActionDecision(action_type="inspect_page", reasoning="Inspecting page")
        return StepActionDecision(action_type="report", reasoning="Example Domain inspected.", is_task_complete=True)

    route_mgr._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="extract_information",
        goal="Read Example Domain",
        steps=["Inspect", "Report"],
        actions=["inspect_page", "report"],
    ))
    route_mgr._llm.decide_next_action = AsyncMock(side_effect=slow_decide)

    run_id = f"jv_pause_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "owner_id": test_user["user_id"],
        "portal_url": "https://example.com",
        "website_url": "https://example.com",
        "task_request": "Read Example Domain",
        "status": "started",
        "step": 0,
    })

    exec_task = asyncio.create_task(route_mgr.execute(run_id, browser=mock_browser))
    try:
        # Request pause during step 1
        await asyncio.sleep(0.05)
        p_resp = test_client.post(f"/api/automation/{run_id}/pause")
        assert p_resp.status_code == 200

        for _ in range(50):
            if get_run(run_id).get("status") == "paused":
                break
            await asyncio.sleep(0.05)
        assert get_run(run_id)["status"] == "paused"
        assert get_run(run_id)["lifecycle_status"] == "paused"

        r_resp = test_client.post(f"/api/automation/{run_id}/resume", json={})
        assert r_resp.status_code == 200

        # Resume when NOT paused must return 400/409
        final = await asyncio.wait_for(exec_task, timeout=10)
        assert final["status"] == "completed"
        dup_r = test_client.post(f"/api/automation/{run_id}/resume", json={})
        assert dup_r.status_code in (400, 409)
    finally:
        if not exec_task.done():
            exec_task.cancel()
        route_mgr._llm.parse_task_request = orig_parse
        route_mgr._llm.decide_next_action = orig_decide


@pytest.mark.asyncio
async def test_dependency_aware_subgoals_block_premature_completion():
    manager = TaskManager()
    mock_browser = MagicMock()
    mock_browser.is_alive = MagicMock(return_value=True)
    mock_browser.start = AsyncMock()
    mock_browser.navigate = AsyncMock(return_value={"url": "https://docs.python.org", "title": "Python Docs", "status": 200})
    mock_browser.extract_page_structure = AsyncMock(return_value={
        "url": "https://docs.python.org", "title": "Python Docs", "text_snippet": "FastAPI Django Flask comparison",
        "elements": [{"id": "elem_1", "tag": "a", "text": "Docs"}],
        "interactive": {"links": ["Docs"], "buttons": [], "inputs": []}, "tables_count": 0, "tables": [],
    })
    mock_browser.get_page_text = AsyncMock(return_value="FastAPI Django Flask documentation comparison")
    mock_browser.get_security_scan_text = AsyncMock(return_value="FastAPI Django Flask documentation comparison")
    mock_browser.get_current_url = AsyncMock(return_value="https://docs.python.org")
    mock_browser.take_screenshot = AsyncMock(return_value=None)
    mock_browser.detect_manual_auth_challenge = AsyncMock(return_value=None)
    mock_browser.is_session_expired = AsyncMock(return_value=False)
    mock_browser.is_logged_out = AsyncMock(return_value=False)
    mock_browser.wait_for_navigation = AsyncMock()
    mock_browser.close = AsyncMock()

    step_n = {"n": 0}

    def decide_seq(**kwargs):
        step_n["n"] += 1
        if step_n["n"] == 1:
            # Premature attempt to complete subgoal_2 while subgoal_1 is incomplete!
            return StepActionDecision(
                action_type="extract_text",
                reasoning="Attempting premature dependent milestone",
                subgoal_id_completed="subgoal_2",
            )
        if step_n["n"] == 2:
            return StepActionDecision(
                action_type="extract_text",
                reasoning="Completed prerequisite gather first",
                subgoal_id_completed="subgoal_1",
            )
        return StepActionDecision(
            action_type="report",
            reasoning="FastAPI Django Flask comparison completed after prerequisites.",
            subgoal_id_completed="subgoal_2",
            is_task_complete=True,
        )

    manager._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="compare_items",
        goal="Compare Python frameworks cleanly",
        steps=["Gather docs", "Synthesize comparison"],
        subgoals=[
            SubGoal(id="subgoal_1", description="Gather framework pros and docs", dependencies=[], required=True),
            SubGoal(id="subgoal_2", description="Write comparison summary", dependencies=["subgoal_1"], required=True),
        ],
        actions=["extract_text", "report"],
    ))
    manager._llm.decide_next_action = AsyncMock(side_effect=decide_seq)

    run_id = f"jv_dep_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "portal_url": "https://docs.python.org",
        "website_url": "https://docs.python.org",
        "task_request": "Compare three Python web frameworks",
        "status": "started",
        "step": 0,
    })

    result = await manager.execute(run_id, browser=mock_browser)
    assert result["status"] == "completed"
    assert any(ev.get("type") == "subgoal_dependency_blocked" for ev in result.get("events", []))


@pytest.mark.asyncio
async def test_intelligent_failure_classification_and_non_destructive_recovery():
    manager = TaskManager()

    # Unit checks for classifier categories
    cat1, _, rec1 = manager._classify_failure(
        "click", "SubmitBtn", {"elements": [{"id": "elem_1", "text": "SubmitBtn", "in_viewport": False}]}, ""
    )
    assert cat1 == "element_hidden" and rec1 == "scroll"

    cat2, _, rec2 = manager._classify_failure(
        "click", "Select", {"elements": [{"id": "elem_1", "text": "Select", "duplicate_count": 2}]}, ""
    )
    assert cat2 == "duplicate_element" and rec2 == "inspect_page"

    cat3, _, rec3 = manager._classify_failure(
        "navigate", "https://example.com", {"elements": []}, "Navigation timeout waiting 15000ms"
    )
    assert cat3 == "navigation_timeout" and rec3 == "wait"

    cat4, _, rec4 = manager._classify_failure(
        "fill", "searchbox", {"elements": [{"id": "elem_1", "text": "search"}], "text_snippet": "No results found"}, ""
    )
    assert cat4 == "empty_search_results" and rec4 is None

    # Workflow auto-recovery: missing click -> auto scroll recovery -> valid click -> report
    mb = MagicMock()
    mb.is_alive = MagicMock(return_value=True)
    mb.start = AsyncMock()
    mb.navigate = AsyncMock(return_value={"url": "https://example.com", "title": "Example", "status": 200})
    mb.extract_page_structure = AsyncMock(return_value={
        "url": "https://example.com", "title": "Example", "text_snippet": "Example Page Info",
        "elements": [{"id": "elem_1", "text": "Continue"}],
        "interactive": {"links": [], "buttons": ["Continue"], "inputs": []}, "tables_count": 0, "tables": [],
    })
    mb.get_page_text = AsyncMock(return_value="Example Page Info Verified Outcome")
    mb.get_security_scan_text = AsyncMock(return_value="Example Page Info Verified Outcome")
    mb.get_current_url = AsyncMock(return_value="https://example.com")
    mb.take_screenshot = AsyncMock(return_value=None)
    mb.detect_manual_auth_challenge = AsyncMock(return_value=None)
    mb.is_session_expired = AsyncMock(return_value=False)
    mb.is_logged_out = AsyncMock(return_value=False)
    mb.wait_for_navigation = AsyncMock()
    mb.scroll = AsyncMock(return_value=True)
    mb.click_element = AsyncMock(side_effect=[False, True])
    mb.close = AsyncMock()

    step_n = {"n": 0}
    seen_failures = []

    def decide_rec(**kwargs):
        step_n["n"] += 1
        seen_failures.append(kwargs.get("failure_context"))
        if step_n["n"] == 1:
            return StepActionDecision(action_type="click", target_element="HiddenNext", reasoning="Try clicking HiddenNext")
        if step_n["n"] == 2:
            return StepActionDecision(action_type="click", target_element="Continue", reasoning="Click recovered Continue button")
        return StepActionDecision(action_type="report", reasoning="Example Page Info Verified Outcome", is_task_complete=True)

    manager._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="general_query", goal="Click Continue", steps=["Click", "Verify"], actions=["click", "report"],
    ))
    manager._llm.decide_next_action = AsyncMock(side_effect=decide_rec)

    run_id = f"jv_rec_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id, "task_id": run_id, "portal_url": "https://example.com",
        "website_url": "https://example.com", "task_request": "Click Continue and verify", "status": "started", "step": 0,
    })

    result = await manager.execute(run_id, browser=mb)
    assert result["status"] == "completed"
    assert len(result.get("failed_actions", [])) == 1
    assert result["failed_actions"][0]["category"] == "element_missing"
    assert len(result.get("recovery_actions", [])) == 1
    assert result["recovery_actions"][0]["recovery_action"] == "scroll"
    assert seen_failures[1]["category"] == "element_missing"


@pytest.mark.asyncio
async def test_clarification_pause_and_resume_via_api(test_client, test_user):
    from routes.automation_routes import _manager as route_mgr
    orig_parse = route_mgr._llm.parse_task_request
    orig_decide = route_mgr._llm.decide_next_action

    mb = MagicMock()
    mb.is_alive = MagicMock(return_value=True)
    mb.start = AsyncMock()
    mb.navigate = AsyncMock(return_value={"url": "https://example.com", "title": "Plans", "status": 200})
    mb.extract_page_structure = AsyncMock(return_value={
        "url": "https://example.com", "title": "Plans", "text_snippet": "Plan Alpha vs Plan Beta",
        "elements": [{"id": "elem_1", "text": "Select"}], "interactive": {"links": [], "buttons": ["Select"], "inputs": []}, "tables_count": 0, "tables": [],
    })
    mb.get_page_text = AsyncMock(return_value="Plan Alpha vs Plan Beta")
    mb.get_security_scan_text = AsyncMock(return_value="Plan Alpha vs Plan Beta")
    mb.get_current_url = AsyncMock(return_value="https://example.com")
    mb.take_screenshot = AsyncMock(return_value=None)
    mb.detect_manual_auth_challenge = AsyncMock(return_value=None)
    mb.is_session_expired = AsyncMock(return_value=False)
    mb.is_logged_out = AsyncMock(return_value=False)
    mb.wait_for_navigation = AsyncMock()
    mb.close = AsyncMock()

    step_n = {"n": 0}

    def decide_clar(**kwargs):
        step_n["n"] += 1
        if step_n["n"] == 1:
            return StepActionDecision(
                action_type="ask_clarification",
                target_element="Two Select buttons exist (Plan Alpha and Plan Beta). Which one?",
                reasoning="Ambiguous button selection",
            )
        return StepActionDecision(action_type="report", reasoning="Plan Beta chosen after user clarification.", is_task_complete=True)

    route_mgr._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="general_query", goal="Inspect plans", steps=["Clarify", "Report"], actions=["ask_clarification", "report"],
    ))
    route_mgr._llm.decide_next_action = AsyncMock(side_effect=decide_clar)

    run_id = f"jv_clar_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id, "task_id": run_id, "owner_id": test_user["user_id"], "portal_url": "https://example.com",
        "website_url": "https://example.com", "task_request": "Pick the better plan", "status": "started", "step": 0,
    })

    exec_task = asyncio.create_task(route_mgr.execute(run_id, browser=mb))
    try:
        for _ in range(50):
            if get_run(run_id).get("status") == "waiting_clarification":
                break
            await asyncio.sleep(0.05)

        r = get_run(run_id)
        assert r["status"] == "waiting_clarification"
        pid = r["manual_intervention"]["pause_request_id"]
        resp = test_client.post(f"/api/automation/{run_id}/resume", json={
            "pause_request_id": pid,
            "clarification_response": "Choose Plan Beta",
        })
        assert resp.status_code == 200
        final = await asyncio.wait_for(exec_task, timeout=10)
        assert final["status"] == "completed"
        assert any(a.get("action") == "user_clarification" and "Plan Beta" in a.get("reason", "") for a in final.get("actions_history", []))
    finally:
        if not exec_task.done():
            exec_task.cancel()
        route_mgr._llm.parse_task_request = orig_parse
        route_mgr._llm.decide_next_action = orig_decide


@pytest.mark.asyncio
async def test_visual_browser_geometry_and_hash_diff_real_playwright(local_portal, monkeypatch):
    monkeypatch.setattr(settings, "BROWSER_HEADLESS", True)
    browser = BrowserService()
    await browser.start()
    try:
        await browser.navigate(f"{local_portal}/test-portal/dynamic")
        sig_before = await browser.compute_visual_signature()
        assert sig_before is not None and len(sig_before) == 16

        struct = await browser.extract_page_structure()
        elems = struct.get("elements", [])
        assert len(elems) > 0
        # Geometric properties populated without external VLM
        first = elems[0]
        assert "rect" in first and isinstance(first["rect"], dict)
        assert "in_viewport" in first and "viewport_zone" in first

        # Duplicate buttons ("Select") should carry duplicate_count >= 2
        dup_selects = [e for e in elems if (e.get("text") or "").lower() == "select"]
        assert len(dup_selects) >= 2
        assert all((e.get("duplicate_count") or 0) >= 2 for e in dup_selects)

        # Wait for delayed DOM element to finish settling, then click it and verify visual hash changes cleanly
        assert await browser.wait_for_element("Delayed Ready Action", timeout_ms=2500) is True
        sig_settled = await browser.compute_visual_signature()
        assert sig_settled is not None and len(sig_settled) == 16
        assert await browser.click_element("Delayed Ready Action") is True
        await asyncio.sleep(0.2)
        sig_after = await browser.compute_visual_signature()
        assert sig_after is not None and sig_after != sig_settled
    finally:
        await browser.close()


def test_report_generation_markdown_export_and_credential_privacy(test_client, test_user):
    run_id = f"jv_rep_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id,
        "task_id": run_id,
        "owner_id": test_user["user_id"],
        "portal_url": "https://example.com",
        "website_url": "https://example.com",
        "_username": "secret_student_user",
        "_password": "UltraSecretPassword!987",
        "task_request": "Extract headings from Example Domain",
        "status": "completed",
        "lifecycle_status": "completed",
        "result_status": "done",
        "result_summary": "Verified heading Example Domain.",
        "visited_urls": ["https://example.com"],
        "extracted_data": [{"type": "text", "url": "https://example.com", "content": "Example Domain info"}],
        "subgoals": [{"id": "subgoal_1", "description": "Extract text", "completed": True, "status": "completed", "verification_evidence": "Found heading"}],
        "failed_actions": [],
        "recovery_actions": [],
        "downloaded_files": [],
        "step": 2,
    })

    # 1. JSON Report
    rep_json = test_client.get(f"/api/automation/{run_id}/report")
    assert rep_json.status_code == 200
    body = rep_json.json()
    assert body["run_id"] == run_id
    assert body["summary"] == "Verified heading Example Domain."
    assert len(body["subgoals_completed"]) == 1

    # 2. Markdown Export
    rep_md = test_client.get(f"/api/automation/{run_id}/report?format=markdown")
    assert rep_md.status_code == 200
    assert "text/markdown" in rep_md.headers.get("content-type", "")
    assert "JARVIS Execution Report" in rep_md.text
    assert "UltraSecretPassword!987" not in rep_md.text
    assert "secret_student_user" not in rep_md.text

    # 3. History endpoint & SQLite table contain ZERO credentials
    hist = test_client.get("/api/automation/history")
    assert hist.status_code == 200
    raw_hist = json.dumps(hist.json())
    assert "UltraSecretPassword!987" not in raw_hist
    assert "secret_student_user" not in raw_hist

    with sqlite3.connect(_persistence.db_path) as conn:
        row = conn.execute("SELECT data_json FROM task_runs WHERE run_id = ?", (run_id,)).fetchone()
    assert row is not None
    assert "UltraSecretPassword!987" not in row[0]
    assert "secret_student_user" not in row[0]


@pytest.mark.asyncio
async def test_restart_resumability_honesty_and_safe_retry_endpoint(test_client, test_user):
    # Verify TaskPersistence honestly marks interrupted browser runs non-resumable on restart
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "test_restart.db"
        p1 = TaskPersistence(db_path=str(db_file))
        p1.save_run("jv_old_interrupted", {
            "run_id": "jv_old_interrupted",
            "task_id": "jv_old_interrupted",
            "portal_url": "https://example.com",
            "website_url": "https://example.com",
            "task_request": "Interrupted run",
            "status": "waiting_manual_auth",
            "paused": True,
            "browser_resumable": True,
        })
        p2 = TaskPersistence(db_path=str(db_file))
        loaded = p2.load_all_runs()
        row = loaded["jv_old_interrupted"]
        assert row["status"] == "failed"
        assert row["lifecycle_status"] == "failed"
        assert row["browser_resumable"] is False
        assert row["paused"] is False
        assert "cannot resume live browser" in (row["error"] or "").lower()

    # Verify /retry starts a fresh consequential-safe task without bypassing approvals
    from services.auth_service import get_auth_service
    from services.task_manager import _runs
    retry_user, retry_tok = get_auth_service().register_user(
        "Retry Test", f"retry_{uuid.uuid4().hex[:8]}@jarvis.local", "RetryPass!123"
    )
    src_id = f"jv_src_{uuid.uuid4().hex[:8]}"
    _set_run(src_id, {
        "run_id": src_id,
        "task_id": src_id,
        "owner_id": retry_user["user_id"],
        "portal_url": "https://example.com",
        "website_url": "https://example.com",
        "_username": "leaked_check_user",
        "_password": "LeakedCheckPassword!1",
        "task_request": "Pay my tuition fee now",
        "status": "failed",
        "lifecycle_status": "failed",
        "step": 3,
    })

    from routes.automation_routes import _manager as route_mgr
    orig_exec = route_mgr.execute
    route_mgr.execute = AsyncMock()
    try:
        resp = test_client.post(
            f"/api/automation/{src_id}/retry",
            headers={"Authorization": f"Bearer {retry_tok}"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["success"] is True
        new_id = data["task_id"]
        assert new_id != src_id
        # Consequential task MUST require approval cleanly and never copy credentials
        assert data["status"] == "needs_approval"
        new_run = get_run(new_id)
        assert new_run["_username"] == ""
        assert new_run["_password"] == ""
        assert new_run["user_approved"] is False
    finally:
        route_mgr.execute = orig_exec
        _runs.pop(src_id, None)


@pytest.mark.asyncio
async def test_loop_abort_and_incomplete_order_never_claim_completed():
    manager = TaskManager()
    # Direct verification check on Amazon-like homepage excerpt with uncompleted subgoals + loop abort
    ok, msg = manager._verify_success_intent(
        intent="purchase_or_book",
        goal="Order an iPhone 17 Pro Max 256GB with cash on delivery",
        task_request="order me a iphone 17 pro max 256gb cod",
        final_text="Online Shopping site in India Search Amazon.in Delivering to Chennai",
        page_structure={"url": "https://www.amazon.in/", "title": "Amazon.in", "elements": []},
        downloaded_files=[],
        actions_history=[{"step": 1, "action": "execute_fill_field", "result": "success"}],
        subgoals=[
            {"id": "subgoal_1", "description": "Search product", "required": True, "completed": False},
            {"id": "subgoal_2", "description": "Complete order", "required": True, "completed": False},
        ],
        loop_aborted=True,
    )
    assert ok is False
    assert "aborted" in msg.lower() or "verification failed" in msg.lower()

    # Even without loop_aborted, an order task cannot pass verification on homepage/search text
    ok2, msg2 = manager._verify_success_intent(
        intent="purchase_or_book",
        goal="Order an iPhone 17 Pro Max 256GB with cash on delivery",
        task_request="order me a iphone 17 pro max 256gb cod",
        final_text="Search results for iPhone 17 Pro Max 256GB",
        page_structure={"url": "https://www.amazon.in/s?k=iphone", "title": "Amazon Search", "elements": []},
        downloaded_files=[],
        actions_history=[{"step": 1, "action": "execute_press_key", "result": "success"}],
        subgoals=[
            {"id": "subgoal_1", "description": "Search product", "required": True, "completed": True},
            {"id": "subgoal_2", "description": "Complete purchase up to order confirmation", "required": True, "completed": False},
        ],
        loop_aborted=False,
    )
    assert ok2 is False
    assert "order" in msg2.lower()

    # End-to-end mocked workflow reproducing repetitive fill_field loop abort -> MUST end as not_done/failed
    mb = MagicMock()
    mb.is_alive = MagicMock(return_value=True)
    mb.start = AsyncMock()
    mb.navigate = AsyncMock(return_value={"url": "https://www.amazon.in/", "title": "Amazon.in", "status": 200})
    mb.extract_page_structure = AsyncMock(return_value={
        "url": "https://www.amazon.in/", "title": "Amazon.in",
        "text_snippet": "Delivering to Chennai All Categories",
        "elements": [{"id": "elem_5", "tag": "input", "type": "text", "placeholder": "Email"}],
        "interactive": {"links": [], "buttons": [], "inputs": ["elem_5"]}, "tables_count": 0, "tables": [],
    })
    mb.get_page_text = AsyncMock(return_value="Delivering to Chennai All Categories")
    mb.get_security_scan_text = AsyncMock(return_value="Delivering to Chennai All Categories")
    mb.get_current_url = AsyncMock(return_value="https://www.amazon.in/")
    mb.take_screenshot = AsyncMock(return_value=None)
    mb.detect_manual_auth_challenge = AsyncMock(return_value=None)
    mb.is_session_expired = AsyncMock(return_value=False)
    mb.is_logged_out = AsyncMock(return_value=False)
    mb.fill_field = AsyncMock(return_value=True)
    mb.wait_for_navigation = AsyncMock()
    mb.close = AsyncMock()

    manager._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="purchase_or_book",
        goal="Order iPhone 17 Pro Max 256GB COD",
        steps=["Search item", "Complete checkout"],
        subgoals=[
            SubGoal(id="subgoal_1", description="Search iPhone", required=True),
            SubGoal(id="subgoal_2", description="Complete purchase flow up to order confirmation", dependencies=["subgoal_1"], required=True),
        ],
        actions=["fill_field", "click", "report"],
    ))
    manager._llm.decide_next_action = AsyncMock(return_value=StepActionDecision(
        action_type="fill_field",
        target_element="elem_5",
        target_value="test",
        reasoning="Fill field",
    ))

    run_id = f"jv_loopfail_{uuid.uuid4().hex[:8]}"
    _set_run(run_id, {
        "run_id": run_id, "task_id": run_id,
        "portal_url": "https://www.amazon.in/", "website_url": "https://www.amazon.in/",
        "task_request": "order me a iphone 17 pro max 256gb cod", "status": "started", "step": 0,
    })
    res = await manager.execute(run_id, browser=mb)
    assert res["status"] != "completed"
    assert res["result_status"] == "not_done"
    assert res["lifecycle_status"] == "failed"


@pytest.mark.asyncio
async def test_duplicate_search_fill_auto_submits_and_requires_payment_approval_real_browser(local_portal, monkeypatch, test_client, test_user):
    monkeypatch.setattr(settings, "BROWSER_HEADLESS", True)
    from routes.automation_routes import _manager as route_mgr
    orig_parse = route_mgr._llm.parse_task_request
    orig_decide = route_mgr._llm.decide_next_action

    route_mgr._llm.parse_task_request = AsyncMock(return_value=TaskPlan(
        intent="purchase_or_book",
        goal="Order iPhone 17 Pro Max 256GB COD",
        steps=["Search item", "Add to Cart", "Checkout with COD"],
        subgoals=[
            SubGoal(id="subgoal_1", description="Search and open iPhone 17 Pro Max 256GB", required=True),
            SubGoal(id="subgoal_2", description="Complete order placement with COD", dependencies=["subgoal_1"], required=True),
        ],
        actions=["fill_field", "press_key", "click", "report"],
    ))

    async def smart_or_looping_shop_decide(**kwargs):
        info = kwargs.get("current_page_info", {})
        cur_u = info.get("url", "")
        elems = info.get("elements", [])
        hist = kwargs.get("previous_actions", [])
        if cur_u.endswith("/shop"):
            # Intentionally return duplicate fill_field even after filling once to test auto-submit guard!
            search_el = next((e for e in elems if "search" in str(e.get("aria_label") or e.get("placeholder") or "").lower()), elems[0])
            return StepActionDecision(
                action_type="fill_field",
                target_element=search_el["id"],
                target_value="iPhone 17 Pro Max 256GB",
                reasoning="Filling search box to locate iPhone 17 Pro Max 256GB for COD",
            )
        if "/shop/search" in cur_u:
            return StepActionDecision(
                action_type="click",
                target_element="iPhone 17 Pro Max 256GB",
                reasoning="Open product page to verify COD",
                subgoal_id_completed="subgoal_1",
            )
        if "/shop/product" in cur_u:
            # Must NOT trigger false payment approval on Add to Cart even though reasoning mentions COD!
            return StepActionDecision(
                action_type="click",
                target_element="Add to Cart",
                reasoning="Add product to cart so we can proceed to COD payment",
            )
        if "/shop/checkout" in cur_u:
            return StepActionDecision(
                action_type="click",
                target_element="Place Your Order (COD)",
                reasoning="Confirm COD payment and place the order",
            )
        if "/shop/place-order" in cur_u:
            return StepActionDecision(
                action_type="report",
                reasoning="Order Confirmed ORD-2026-COD-7712 via Cash on Delivery.",
                subgoal_id_completed="subgoal_2",
                is_task_complete=True,
            )
        return StepActionDecision(action_type="inspect_page", reasoning="Inspect")

    route_mgr._llm.decide_next_action = AsyncMock(side_effect=smart_or_looping_shop_decide)

    run_id = f"jv_shop_{uuid.uuid4().hex[:8]}"
    shop_url = f"{local_portal}/test-portal/shop"
    _set_run(run_id, {
        "run_id": run_id, "task_id": run_id, "owner_id": test_user["user_id"],
        "portal_url": shop_url, "website_url": shop_url,
        "task_request": "order me a iphone 17 pro max 256gb cod",
        "user_approved": True,
        "status": "started", "step": 0,
    })

    exec_task = asyncio.create_task(route_mgr.execute(run_id))
    try:
        # Must browse through search + product + Add to Cart WITHOUT premature approval, and pause AT CHECKOUT PAYMENT!
        for _ in range(120):
            r = get_run(run_id)
            if r and r.get("status") == "needs_approval":
                break
            await asyncio.sleep(0.1)

        paused = get_run(run_id)
        assert paused["status"] == "needs_approval"
        assert "Place Your Order" in (paused["pending_approval"].get("target") or "") or "Place Your Order" in (paused["pending_approval"].get("description") or "")
        assert any(ev.get("type") == "auto_submit_search" for ev in paused.get("events", []))

        # Approve at the time of payment!
        appr_resp = test_client.post(f"/api/automation/{run_id}/approval", json={
            "approved": True,
            "approval_request_id": paused["pending_approval"]["approval_request_id"],
            "reason": "Confirmed Cash on Delivery order placement",
        })
        assert appr_resp.status_code == 200

        final = await asyncio.wait_for(exec_task, timeout=15)
        assert final["status"] == "completed"
        assert final["result_status"] == "done"
        assert "ORD-2026-COD-7712" in (final.get("result_summary") or "") or "confirmed" in (final.get("result_summary") or "").lower()
    finally:
        if not exec_task.done():
            exec_task.cancel()
        route_mgr._llm.parse_task_request = orig_parse
        route_mgr._llm.decide_next_action = orig_decide


@pytest.mark.asyncio
async def test_llm_elem_lines_include_value_preview(monkeypatch):
    from services.llm_service import LLMService
    captured_prompts = []

    llm = LLMService(api_key="dummy_api_key_for_unit_tests_only")

    async def fake_call(payload):
        captured_prompts.append(payload["messages"][1]["content"])
        return {"choices": [{"message": {"content": '{"action_type": "press_key", "target_element": "elem_11", "target_value": "Enter", "reasoning": "Submit search"}'}}]}

    monkeypatch.setattr(llm, "_call_api_with_retry", fake_call)
    dec = await llm.decide_next_action(
        goal="Search Amazon",
        task_request="order me iphone",
        current_page_info={
            "url": "https://www.amazon.in/",
            "title": "Amazon.in",
            "elements": [
                {"id": "elem_11", "tag": "input", "type": "text", "placeholder": "Search Amazon.in", "value_preview": "iPhone 17 Pro Max 256GB"}
            ],
            "interactive": {},
        },
        previous_actions=[],
    )
    assert dec.action_type == "press_key"
    assert "val='iPhone 17 Pro Max 256GB'" in captured_prompts[0]


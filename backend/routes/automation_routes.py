"""
Unified Automation execution API for JARVIS dashboard.

Endpoints:
  POST /api/automation/start          — Create session and start background agent workflow.
  GET  /api/automation/{task_id}/status     — Get live task status, DOM structure, and step info.
  GET  /api/automation/{task_id}/events     — Live Server-Sent Events (SSE) stream of agent steps.
  GET  /api/automation/{task_id}/screenshot — Real Playwright screenshot (image/png).
  POST /api/automation/{task_id}/approval   — Human approval decision (resumes same session).
  POST /api/automation/{task_id}/stop       — Stop running task and close browser.
  POST /api/automation/execute              — Synchronous execution bridge (backward-compatible).
"""

from __future__ import annotations

import asyncio
import html
import io
import logging
import os
import re
from pathlib import Path
from typing import Any, Optional
from pydantic import BaseModel, Field
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Response, status
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse

from config import settings
from services.auth_service import assert_task_owner, require_auth
from services.task_manager import TaskManager, get_run
from utils.action_logger import log_action
from utils.redaction import redact_sensitive

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/automation", tags=["JARVIS Automation Bridge"])

_manager = TaskManager()


class AutomationStartRequest(BaseModel):
    url: Optional[str] = None
    portalUrl: Optional[str] = None
    instruction: Optional[str] = None
    prompt: Optional[str] = None
    username: Optional[str] = ""
    password: Optional[str] = ""
    userApproved: Optional[bool] = False
    approvalRecordId: Optional[str] = None
    source: Optional[str] = "jarvis-dashboard"


class AutomationStartResponse(BaseModel):
    task_id: str
    status: str       # "started" | "needs_approval" | "invalid"
    message: str
    allowed: bool = True
    reason: Optional[str] = None


class AutomationApprovalRequest(BaseModel):
    approved: bool
    reason: Optional[str] = ""
    approval_request_id: Optional[str] = None


class UserActionRequest(BaseModel):
    action_type: str = "click"  # "click" | "fill_form" | "navigate" | etc.
    target: str                 # element_id (elem_1) or semantic label / text / URL
    value: Optional[str] = ""
    approval_request_id: Optional[str] = None


class AutomationResumeRequest(BaseModel):
    pause_request_id: Optional[str] = None
    clarification_response: Optional[str] = None


class AutomationStatusResponse(BaseModel):
    task_id: str
    status: str       # "started" | "running" | "needs_approval" | "waiting_manual_auth" | "paused" | "completed" | "not_done" | "failed" | "stopped"
    lifecycle_status: Optional[str] = None  # "pending" | "running" | "waiting_for_approval" | "waiting_for_manual_auth" | "paused" | "completed" | "failed" | "cancelled" | "blocked"
    step: int = 0
    current_action: Optional[str] = None
    current_url: Optional[str] = None
    current_title: Optional[str] = None
    result_status: Optional[str] = None
    result_summary: Optional[str] = None
    error: Optional[str] = None
    latest_dom: dict[str, Any] = Field(default_factory=dict)
    pending_approval: Optional[dict[str, Any]] = None
    manual_intervention: Optional[dict[str, Any]] = None
    paused: bool = False
    browser_resumable: bool = False
    current_subgoal: Optional[dict[str, Any]] = None
    downloaded_files: list[Any] = Field(default_factory=list)
    extracted_data: list[Any] = Field(default_factory=list)
    subgoals: list[dict[str, Any]] = Field(default_factory=list)
    failed_actions: list[dict[str, Any]] = Field(default_factory=list)
    recovery_actions: list[dict[str, Any]] = Field(default_factory=list)
    visited_urls: list[str] = Field(default_factory=list)
    final_report: Optional[dict[str, Any]] = None
    events: list[dict[str, Any]] = Field(default_factory=list)
    has_screenshot: bool = False
    started_at: Optional[str] = None
    updated_at: Optional[str] = None
    prompt: Optional[str] = None
    goal: Optional[str] = None
    verified: bool = False
    verification_evidence: Optional[str] = None
    verification_details: Optional[str] = None
    steps: list[str] = Field(default_factory=list)
    last_decision: Optional[dict[str, Any]] = None


class AutomationExecuteResponse(BaseModel):
    status: str       # "completed" | "needs_approval" | "invalid" | "failed" | "not_done" | "stopped"
    message: str
    summary: Optional[str] = None
    steps: list[str] = Field(default_factory=list)
    taskId: Optional[str] = None
    task_id: Optional[str] = None


# ── 1. Start Automation Task (Asynchronous) ───────────────────────────────────

@router.post(
    "/start",
    response_model=AutomationStartResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Start an autonomous agent task session",
)
async def start_automation_task(
    body: AutomationStartRequest,
    background_tasks: BackgroundTasks,
    current_user: dict = Depends(require_auth),
):
    """
    Validates inputs, initializes TaskManager session bound to the authenticated user,
    and kicks off the autonomous browser agent in the background.
    Client-supplied approval booleans are intentionally ignored.
    """
    effective_url = (body.portalUrl or body.url or "").strip()
    effective_prompt = (body.instruction or body.prompt or "").strip()

    if not effective_url or not effective_prompt:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Both website URL and natural-language instruction are required.",
        )

    session = await _manager.create_automation_session(
        website_url=effective_url,
        instruction=effective_prompt,
        username=body.username or "",
        password=body.password or "",
        user_approved=False,
        owner_id=current_user["user_id"],
    )

    if not session.get("allowed", False):
        return AutomationStartResponse(
            task_id=session["task_id"],
            status=session["status"],
            message=session["message"],
            allowed=False,
            reason=session.get("reason"),
        )

    # Launch autonomous agent loop as a detached event-loop task via BackgroundTasks
    task_id = session["task_id"]
    background_tasks.add_task(_manager.spawn_execute, task_id)

    return AutomationStartResponse(
        task_id=task_id,
        status=session.get("status", "started"),
        message=session.get("message") or "Agent session started. Connect to events stream or poll status.",
        allowed=True,
        reason=session.get("reason"),
    )


@router.get(
    "/history",
    summary="List persistent sanitized task execution history and reports",
)
async def list_automation_history(limit: int = 100, current_user: dict = Depends(require_auth)):
    safe_limit = max(1, min(limit, 500))
    return {"tasks": _manager.list_history(limit=safe_limit, owner_id=current_user["user_id"])}


# ── 2. Get Live Status ────────────────────────────────────────────────────────

@router.get(
    "/{task_id}/status",
    response_model=AutomationStatusResponse,
    summary="Get current status, DOM structure, and step log for a task",
)
async def get_task_status(task_id: str, current_user: dict = Depends(require_auth)):
    run = assert_task_owner(_manager.get_status(task_id), current_user, task_id)

    has_shot = bool(run.get("latest_screenshot_path") and os.path.exists(run["latest_screenshot_path"])) or (run.get("browser") is not None)
    subgoals_list = run.get("subgoals", []) or (run.get("plan", {}).get("subgoals", []) if isinstance(run.get("plan"), dict) else [])
    cur_sg_id = run.get("current_subgoal_id")
    cur_sg = next((sg for sg in subgoals_list if sg.get("id") == cur_sg_id), None) or next((sg for sg in subgoals_list if not sg.get("completed")), None)
    is_live_browser = bool(run.get("browser") is not None and run.get("browser_resumable", False))

    return AutomationStatusResponse(
        task_id=task_id,
        status=run.get("status", "unknown"),
        lifecycle_status=run.get("lifecycle_status"),
        step=run.get("step", 0),
        current_action=run.get("current_action"),
        current_url=run.get("current_url") or run.get("website_url"),
        current_title=run.get("current_title"),
        result_status=run.get("result_status"),
        result_summary=run.get("result_summary"),
        error=run.get("error"),
        latest_dom=run.get("latest_dom", {}),
        pending_approval=run.get("pending_approval"),
        manual_intervention=run.get("manual_intervention"),
        paused=bool(run.get("paused", False)),
        browser_resumable=is_live_browser,
        current_subgoal=cur_sg,
        downloaded_files=run.get("downloaded_files", []),
        extracted_data=run.get("extracted_data", []),
        subgoals=subgoals_list,
        failed_actions=run.get("failed_actions", []),
        recovery_actions=run.get("recovery_actions", []),
        visited_urls=list(run.get("visited_urls") or run.get("_visited_urls") or []),
        final_report=run.get("final_report") or _manager.build_detailed_report(task_id),
        events=redact_sensitive(run.get("events", [])[-50:]),  # return latest 50 redacted events
        has_screenshot=has_shot,
        started_at=run.get("started_at"),
        updated_at=run.get("updated_at"),
        prompt=run.get("task_request"),
        goal=run.get("plan", {}).get("goal") if isinstance(run.get("plan"), dict) else None,
        verified=bool(run.get("verified", False)),
        verification_evidence=run.get("verification_evidence"),
        verification_details=run.get("verification_evidence") or run.get("result_summary"),
        steps=[e.get("title", "") for e in run.get("events", []) if isinstance(e, dict) and e.get("title")],
        last_decision=run.get("last_decision"),
    )


# ── 3. Server-Sent Events (SSE) Stream ────────────────────────────────────────

@router.get(
    "/{task_id}/events",
    summary="Live SSE event stream of agent actions, DOM observations, and results",
)
async def get_task_events_stream(task_id: str, current_user: dict = Depends(require_auth)):
    assert_task_owner(_manager.get_status(task_id), current_user, task_id)

    return StreamingResponse(
        _manager.event_generator(task_id),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


# ── 4. Live Screenshot Retrieval ──────────────────────────────────────────────

@router.get(
    "/{task_id}/screenshot",
    summary="Get the latest real Playwright browser screenshot",
)
async def get_task_screenshot(task_id: str, current_user: dict = Depends(require_auth)):
    assert_task_owner(_manager.get_status(task_id), current_user, task_id)

    data = await _manager.get_screenshot_bytes(task_id)
    if not data:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Screenshot not yet available for this task.",
        )

    return Response(
        content=data,
        media_type="image/png",
        headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
    )


# ── 5. Human Approval Decision (Issue 6) ──────────────────────────────────────

@router.post(
    "/{task_id}/approval",
    summary="Approve or deny a paused consequential action in the same browser session",
)
@router.post(
    "/{task_id}/approve",
    summary="Approve or deny alias for live agent workspace",
)
async def respond_to_approval(
    task_id: str,
    body: AutomationApprovalRequest,
    current_user: dict = Depends(require_auth),
):
    assert_task_owner(_manager.get_status(task_id), current_user, task_id)

    res = _manager.request_approval_decision(
        task_id,
        body.approved,
        body.reason or "",
        approval_request_id=body.approval_request_id,
    )
    if not res.get("success", False):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=res.get("message", "Could not process approval."),
        )

    return res


# ── 6. Live DOM Inspection & User Manual Access ──────────────────────────────

@router.get(
    "/{task_id}/dom",
    summary="Get full structured DOM elements, tables, and interactive controls for user inspection",
)
async def get_task_dom(task_id: str, current_user: dict = Depends(require_auth)):
    run = assert_task_owner(_manager.get_status(task_id), current_user, task_id)
    return redact_sensitive(run.get("latest_dom", {}))


@router.get(
    "/{task_id}/html",
    summary="Get sanitized escaped HTML source snapshot of the current page (never executable)",
)
async def get_task_html(task_id: str, current_user: dict = Depends(require_auth)):
    run = assert_task_owner(_manager.get_status(task_id), current_user, task_id)
    live_run = get_run(task_id)
    browser = live_run.get("browser") if live_run else None
    raw_content = ""
    if browser and getattr(browser, "_page", None):
        try:
            raw_content = await browser._page.content()
        except Exception:
            raw_content = ""
    if not raw_content:
        raw_content = str((run.get("latest_dom") or {}).get("text_snippet") or "")
    redacted_source = str(redact_sensitive(raw_content[:200_000]))
    escaped_source = html.escape(redacted_source)
    return JSONResponse(
        content={
            "task_id": task_id,
            "url": run.get("current_url") or run.get("website_url") or "",
            "title": run.get("current_title") or "",
            "content_type": "text/plain",
            "html_text": redacted_source,
            "html_escaped": escaped_source,
            "truncated": len(raw_content) > 200_000,
        },
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "sandbox; default-src 'none'",
        },
    )


@router.post(
    "/{task_id}/act",
    summary="User manual action intervention via the unified validated execution gateway",
)
async def user_act_on_dom(
    task_id: str,
    body: UserActionRequest,
    current_user: dict = Depends(require_auth),
):
    assert_task_owner(_manager.get_status(task_id), current_user, task_id)
    res = await _manager.manual_user_action(
        task_id,
        body.action_type,
        body.target,
        body.value or "",
        actor_user_id=current_user["user_id"],
        approval_request_id=body.approval_request_id,
    )
    if not res.get("success", False):
        status_code = int(res.get("status_code") or status.HTTP_400_BAD_REQUEST)
        raise HTTPException(
            status_code=status_code,
            detail=res.get("message", "Manual action rejected."),
        )
    return res


# ── 7. Stop Task ──────────────────────────────────────────────────────────────

@router.post(
    "/{task_id}/stop",
    summary="Stop a running agent task and clean up browser session",
)
async def stop_task(task_id: str, current_user: dict = Depends(require_auth)):
    assert_task_owner(_manager.get_status(task_id), current_user, task_id)

    res = _manager.stop_task(task_id)
    return res


@router.post(
    "/{task_id}/pause",
    summary="Pause an active agent task at the next safe step boundary while preserving browser session",
)
async def pause_task_endpoint(task_id: str, current_user: dict = Depends(require_auth)):
    assert_task_owner(_manager.get_status(task_id), current_user, task_id)
    res = _manager.pause_task(task_id)
    if not res.get("success"):
        raise HTTPException(
            status_code=int(res.get("status_code") or status.HTTP_400_BAD_REQUEST),
            detail=res.get("message", "Unable to pause task."),
        )
    return res


@router.post(
    "/{task_id}/resume",
    summary="Resume a paused or manual-intervention task after verifying page/session state",
)
async def resume_task_endpoint(
    task_id: str,
    body: Optional[AutomationResumeRequest] = None,
    current_user: dict = Depends(require_auth),
):
    assert_task_owner(_manager.get_status(task_id), current_user, task_id)
    req = body or AutomationResumeRequest()
    res = _manager.resume_task(
        task_id,
        pause_request_id=req.pause_request_id,
        clarification_response=req.clarification_response,
    )
    if not res.get("success"):
        raise HTTPException(
            status_code=int(res.get("status_code") or status.HTTP_400_BAD_REQUEST),
            detail=res.get("message", "Unable to resume task."),
        )
    return res


@router.post(
    "/{task_id}/retry",
    summary="Create and start a fresh safe retry task for a finished run (no credential reuse or approval bypass)",
)
async def retry_task_endpoint(
    task_id: str,
    background_tasks: BackgroundTasks,
    current_user: dict = Depends(require_auth),
):
    assert_task_owner(_manager.get_status(task_id), current_user, task_id)
    res = await _manager.retry_safe_task(task_id, owner_id=current_user["user_id"])
    if not res.get("success"):
        raise HTTPException(
            status_code=int(res.get("status_code") or status.HTTP_400_BAD_REQUEST),
            detail=res.get("message", "Unable to retry task."),
        )
    new_tid = res.get("task_id")
    if res.get("allowed") and new_tid:
        background_tasks.add_task(_manager.spawn_execute, new_tid)
    return res


@router.get(
    "/{task_id}/report",
    summary="Get truthful structured task execution report as JSON or Markdown",
)
async def get_task_report_endpoint(
    task_id: str,
    format: str = "json",
    current_user: dict = Depends(require_auth),
):
    assert_task_owner(_manager.get_status(task_id), current_user, task_id)
    report = _manager.build_detailed_report(task_id)
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report for task '{task_id}' not found.",
        )
    if format.lower() in {"md", "markdown"}:
        md_text = _manager.render_report_markdown(report)
        return Response(
            content=md_text,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="jarvis_report_{task_id}.md"'},
        )
    return report


# ── 7. Download Task Artifact (Downloads) ──────────────────────────────────────

@router.get(
    "/{task_id}/download/{filename}",
    summary="Download a file retrieved by the agent during the task",
)
async def download_task_artifact(
    task_id: str,
    filename: str,
    current_user: dict = Depends(require_auth),
):
    # Strictly verify task ownership and canonical per-task downloads/<task_id>/ directory
    if not re.match(r"^[A-Za-z0-9_-]{1,64}$", task_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid task identifier.",
        )

    run = assert_task_owner(_manager.get_status(task_id), current_user, task_id)

    safe_name = os.path.basename(filename)
    if (
        not safe_name
        or safe_name != filename
        or "\x00" in filename
        or ".." in filename
        or "/" in filename
        or "\\" in filename
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename or path traversal detected.",
        )

    # Verify that the file was actually downloaded and registered by THIS task
    downloaded = run.get("downloaded_files", [])
    task_file_entry = next(
        (
            f for f in downloaded
            if isinstance(f, dict) and (
                f.get("filename") == safe_name
                or (f.get("path") and os.path.basename(str(f["path"])) == safe_name)
            )
        ),
        None,
    )
    if not task_file_entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Artifact '{safe_name}' does not belong to task '{task_id}'.",
        )

    downloads_root = Path(getattr(settings, "DOWNLOADS_DIRECTORY", "downloads")).resolve()
    task_dir = (downloads_root / task_id).resolve()
    if task_dir.parent != downloads_root or task_dir.is_symlink():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid task artifact directory.")

    candidate = (task_dir / safe_name).resolve()
    if candidate.parent != task_dir or candidate.is_symlink() or (task_dir / safe_name).is_symlink():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Artifact path escapes task directory.")

    # If run state recorded a path, it must resolve strictly to this canonical file (no temp/shared fallback)
    recorded_path = task_file_entry.get("path")
    if recorded_path:
        if Path(str(recorded_path)).is_symlink() or Path(str(recorded_path)).resolve() != candidate:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Recorded artifact path outside canonical task directory.")

    if candidate.is_file() and candidate.stat().st_size > 0:
        return FileResponse(
            str(candidate),
            filename=safe_name,
            media_type="application/octet-stream",
            headers={"X-Content-Type-Options": "nosniff"},
        )

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Artifact '{safe_name}' not found in task directory.",
    )


# ── 8. Synchronous Execution Bridge (Backward Compatibility & Tests) ─────────

@router.post(
    "/execute",
    response_model=AutomationExecuteResponse,
    summary="Synchronous execution endpoint for backward compatibility",
)
async def execute_dashboard_task(
    body: AutomationStartRequest,
    current_user: dict = Depends(require_auth),
):
    """
    Synchronous bridge for existing tests and CLI callers.
    Requires authentication; client-supplied approval booleans cannot bypass review.
    """
    effective_url = (body.portalUrl or body.url or "").strip()
    effective_prompt = (body.instruction or body.prompt or "").strip()

    if not effective_url or not effective_prompt:
        return AutomationExecuteResponse(
            status="invalid",
            message="Please provide both a valid website URL and a task instruction.",
            summary="Missing required fields.",
            steps=["Input validation failed: empty URL or instruction"],
        )

    session = await _manager.create_automation_session(
        website_url=effective_url,
        instruction=effective_prompt,
        username=body.username or "",
        password=body.password or "",
        user_approved=False,
        owner_id=current_user["user_id"],
    )

    task_id = session["task_id"]

    if not session.get("allowed", False) or session.get("status") == "needs_approval":
        steps = [
            "URL format & domain safety check",
            "Prompt injection rules & ML classifier",
            f"Result: {session.get('reason') or session.get('status')}",
        ]
        return AutomationExecuteResponse(
            status=session["status"],
            message=session["message"],
            summary=session.get("reason") or session["message"],
            steps=steps,
            taskId=task_id,
            task_id=task_id,
        )

    # Run execution directly and await completion
    result = await _manager.execute(task_id)

    events = result.get("events", [])
    steps_log = [f"{e.get('title')}: {e.get('details', {}).get('summary', '')}" for e in events if e.get("title")]
    if not steps_log:
        steps_log = [f"Execution status: {result.get('status', 'unknown')}"]

    raw_status = result.get("status", "unknown")
    result_status = result.get("result_status")
    
    # Truthful status mapping (Section A: Never convert failed/not_done into completed)
    if raw_status in {"done", "completed"} and result_status == "done":
        res_status = "completed"
    elif raw_status == "needs_approval":
        res_status = "needs_approval"
    elif raw_status == "stopped":
        res_status = "stopped"
    elif raw_status in {"failed", "not_done"} or result_status == "not_done":
        res_status = "failed" if raw_status == "failed" else "not_done"
    else:
        res_status = raw_status

    summary = result.get("result_summary") or result.get("error")
    if not summary:
        summary = f"Task execution finished with status: {res_status}"

    return AutomationExecuteResponse(
        status=res_status,
        message=summary,
        summary=summary,
        steps=steps_log,
        taskId=task_id,
        task_id=task_id,
    )

"""
Approval API routes.

POST /api/approval/respond — Accept frontend approval response.

IMPORTANT: Frontend approval is a convenience UI only.
           The official confirm.py result is always the binding gate.
           This endpoint records the student's intent but does NOT
           execute irreversible actions on its own.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, status

from schemas.approval_schema import ApprovalRespondRequest, ApprovalRespondResponse
from services.approval_service import ApprovalService
from services.auth_service import assert_task_owner, require_auth
from services.task_manager import TaskManager, get_run
from utils.action_logger import log_action

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/approval", tags=["Approval"])

_approval = ApprovalService()
_manager = TaskManager()


@router.post(
    "/respond",
    response_model=ApprovalRespondResponse,
    summary="Submit frontend approval response for an irreversible action",
)
async def approval_respond(
    body: ApprovalRespondRequest,
    current_user: dict = Depends(require_auth),
):
    """
    Records the user's frontend approval/denial after verifying ownership and pending approval.
    Calls official confirm.py as the binding gate and fails closed if confirm.py is unavailable.
    """
    run = assert_task_owner(get_run(body.run_id), current_user, body.run_id)

    if not run.get("pending_approval"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"No active approval is currently pending for run '{body.run_id}'.",
        )

    # Log frontend decision (never executes action itself)
    log_action(
        body.run_id,
        run.get("step", 0) + 1,
        "frontend_approval_received",
        target=body.action_description,
        value=body.approved,
        reason=body.student_comment or "User responded via UI",
    )

    if not body.approved:
        log_action(
            body.run_id,
            run.get("step", 0) + 2,
            "action_denied_by_student",
            target=body.action_description,
            reason="User denied via frontend",
        )
        res = _manager.request_approval_decision(body.run_id, False, "User denied via frontend")
        if not res.get("success", False):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=res.get("message", "Could not process denial."))
        return ApprovalRespondResponse(
            run_id=body.run_id,
            action_description=body.action_description,
            frontend_approved=False,
            official_confirmed=None,
            final_decision="denied",
            message="Action denied via frontend interface.",
        )

    # User approved via frontend — still must call official confirm.py (fail closed if unavailable)
    portal_url = run.get("portal_url", "")
    confirm_result = await _approval.request_confirmation(
        body.action_description,
        portal_url,
        body.run_id,
    )

    if confirm_result.get("source") == "official_confirm":
        official_confirmed = bool(confirm_result.get("approved", False))
    else:
        # Fail closed when official confirm.py is unavailable — frontend approval alone cannot authorize
        official_confirmed = False

    log_action(
        body.run_id,
        run.get("step", 0) + 3,
        "official_confirmation_result",
        target=body.action_description,
        value=official_confirmed,
        reason=confirm_result.get("message"),
    )

    res = _manager.request_approval_decision(
        body.run_id,
        official_confirmed,
        confirm_result.get("message", "Official confirmation recorded"),
    )
    if not res.get("success", False):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=res.get("message", "Could not process approval."))

    final_decision = "approved" if official_confirmed else "denied"
    return ApprovalRespondResponse(
        run_id=body.run_id,
        action_description=body.action_description,
        frontend_approved=True,
        official_confirmed=official_confirmed,
        final_decision=final_decision,
        message=confirm_result.get("message", ""),
    )


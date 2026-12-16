"""
SQLite Task and Approval Persistence for JARVIS TaskManager.
Ensures task state, execution history, and approval records persist across server restarts.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from config import settings

logger = logging.getLogger(__name__)

_DB_LOCK = threading.Lock()


class TaskPersistence:
    """Manages SQLite storage for task runs and human approval requests."""

    def __init__(self, db_path: Optional[str] = None):
        if db_path:
            self.db_path = Path(db_path).resolve()
        else:
            default_path = getattr(settings, "DATABASE_PATH", None)
            if default_path:
                self.db_path = Path(default_path).resolve()
            else:
                self.db_path = (Path(__file__).parent.parent / "data" / "tasks.db").resolve()

        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 5000")
        except Exception:
            pass
        return conn

    def _init_db(self) -> None:
        """Create task_runs and task_approvals tables if they don't exist."""
        with _DB_LOCK:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS task_runs (
                        run_id TEXT PRIMARY KEY,
                        task_id TEXT,
                        status TEXT NOT NULL,
                        result_status TEXT,
                        result_summary TEXT,
                        error TEXT,
                        data_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS task_approvals (
                        approval_request_id TEXT PRIMARY KEY,
                        run_id TEXT NOT NULL,
                        action TEXT,
                        description TEXT,
                        status TEXT NOT NULL,
                        approved INTEGER,
                        created_at TEXT NOT NULL,
                        resolved_at TEXT,
                        FOREIGN KEY (run_id) REFERENCES task_runs(run_id)
                    )
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_task_runs_status ON task_runs(status)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_task_approvals_run ON task_approvals(run_id)")
                conn.commit()
            except Exception as exc:
                logger.error("Failed to initialize SQLite database: %s", exc)
            finally:
                conn.close()

    def save_run(self, run_id: str, data: dict[str, Any]) -> None:
        """Persist or update a task run while strictly stripping secrets, cookies, and live handles."""
        excluded_keys = {
            "browser",
            "_approval_event",
            "_pause_event",
            "_manual_auth_event",
            "_username",
            "_password",
            "password",
            "username",
            "cookies",
            "auth_token",
            "session_token",
        }
        sanitized = {}
        for k, v in data.items():
            if k in excluded_keys:
                continue
            if isinstance(v, set):
                sanitized[k] = list(v)
            else:
                sanitized[k] = v

        try:
            data_json = json.dumps(sanitized, default=str)
        except Exception as exc:
            logger.warning("Error serializing run %s: %s", run_id, exc)
            data_json = "{}"

        now = datetime.now(tz=timezone.utc).isoformat()
        status = data.get("status", "pending")
        task_id = data.get("task_id")
        result_status = data.get("result_status")
        result_summary = data.get("result_summary")
        error = data.get("error")
        created_at = data.get("started_at") or now

        with _DB_LOCK:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO task_runs (run_id, task_id, status, result_status, result_summary, error, data_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(run_id) DO UPDATE SET
                        status = excluded.status,
                        result_status = excluded.result_status,
                        result_summary = excluded.result_summary,
                        error = excluded.error,
                        data_json = excluded.data_json,
                        updated_at = excluded.updated_at
                """, (run_id, task_id, status, result_status, result_summary, error, data_json, created_at, now))
                conn.commit()
            except Exception as exc:
                logger.error("Failed to persist run %s: %s", run_id, exc)
            finally:
                conn.close()

    def load_all_runs(self) -> dict[str, dict[str, Any]]:
        """Load all saved task runs from database on startup cleanly without faking active browsers."""
        runs: dict[str, dict[str, Any]] = {}
        with _DB_LOCK:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                cursor.execute("SELECT run_id, data_json FROM task_runs")
                for row in cursor.fetchall():
                    try:
                        data = json.loads(row["data_json"])
                        # Ensure secrets never enter loaded state even from legacy rows
                        for secret_k in ("_username", "_password", "username", "password", "cookies"):
                            data.pop(secret_k, None)
                        if isinstance(data.get("_approved_actions"), list):
                            data["_approved_actions"] = set(data["_approved_actions"])
                        # Interrupted non-terminal tasks from a previous server process cannot resume destroyed browsers
                        if str(data.get("status") or "").lower() in {
                            "started", "running", "paused", "waiting_manual_auth", "waiting_clarification"
                        }:
                            msg = "Session interrupted by backend restart — cannot resume live browser session after restart."
                            data["status"] = "failed"
                            data["lifecycle_status"] = "failed"
                            data["result_status"] = "not_done"
                            data["pending_approval"] = None
                            data["manual_intervention"] = None
                            data["paused"] = False
                            if not data.get("result_summary"):
                                data["result_summary"] = msg
                            if not data.get("error"):
                                data["error"] = msg
                        elif str(data.get("status") or "").lower() == "needs_approval":
                            data["lifecycle_status"] = data.get("lifecycle_status") or "waiting_for_approval"
                        data["browser_resumable"] = False
                        runs[row["run_id"]] = data
                    except Exception:
                        pass
            except Exception as exc:
                logger.error("Failed to load runs from database: %s", exc)
            finally:
                conn.close()
        return runs

    def list_runs(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return recent sanitized task run summaries ordered newest first."""
        with _DB_LOCK:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT run_id, data_json, created_at, updated_at FROM task_runs ORDER BY updated_at DESC LIMIT ?",
                    (max(1, min(limit, 500)),),
                )
                out = []
                for row in cursor.fetchall():
                    try:
                        d = json.loads(row["data_json"])
                        out.append({
                            "run_id": row["run_id"],
                            "task_id": d.get("task_id") or row["run_id"],
                            "website_url": d.get("website_url") or d.get("portal_url") or "",
                            "current_url": d.get("current_url") or d.get("website_url") or "",
                            "task_request": d.get("task_request") or "",
                            "status": d.get("status") or "unknown",
                            "lifecycle_status": d.get("lifecycle_status") or d.get("status") or "unknown",
                            "result_status": d.get("result_status"),
                            "result_summary": d.get("result_summary"),
                            "error": d.get("error"),
                            "step": d.get("step", 0),
                            "subgoals": d.get("subgoals") or [],
                            "downloaded_files": d.get("downloaded_files") or [],
                            "extracted_data": d.get("extracted_data") or [],
                            "visited_urls": d.get("_visited_urls") or [],
                            "failed_actions": d.get("failed_actions") or [],
                            "recovery_actions": d.get("recovery_actions") or [],
                            "report": d.get("final_report"),
                            "started_at": d.get("started_at") or row["created_at"],
                            "updated_at": d.get("updated_at") or row["updated_at"],
                        })
                    except Exception:
                        continue
                return out
            except Exception as exc:
                logger.error("Failed to list runs: %s", exc)
                return []
            finally:
                conn.close()

    def save_approval_request(
        self,
        approval_request_id: str,
        run_id: str,
        action: str,
        description: str,
        status: str = "pending",
        approved: Optional[bool] = None,
    ) -> None:
        """Persist an approval request."""
        now = datetime.now(tz=timezone.utc).isoformat()
        appr_val = 1 if approved is True else (0 if approved is False else None)
        with _DB_LOCK:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO task_approvals (approval_request_id, run_id, action, description, status, approved, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(approval_request_id) DO UPDATE SET
                        status = excluded.status,
                        approved = excluded.approved,
                        resolved_at = ?
                """, (approval_request_id, run_id, action, description, status, appr_val, now, now if approved is not None else None))
                conn.commit()
            except Exception as exc:
                logger.error("Failed to save approval request: %s", exc)
            finally:
                conn.close()

    def get_approval_request(self, approval_request_id: str) -> Optional[dict[str, Any]]:
        """Retrieve persisted approval request by ID to detect replay or stale resolution."""
        if not approval_request_id:
            return None
        with _DB_LOCK:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT approval_request_id, run_id, action, description, status, approved, created_at, resolved_at "
                    "FROM task_approvals WHERE approval_request_id = ?",
                    (approval_request_id,),
                )
                row = cursor.fetchone()
                return dict(row) if row else None
            except Exception as exc:
                logger.debug("Failed to fetch approval request %s: %s", approval_request_id, exc)
                return None
            finally:
                conn.close()

    def delete_approval_request(self, approval_request_id: str) -> None:
        """Delete an approval entry when re-initializing an explicit test fixture run."""
        if not approval_request_id:
            return
        with _DB_LOCK:
            conn = self._get_connection()
            try:
                conn.cursor().execute("DELETE FROM task_approvals WHERE approval_request_id = ?", (approval_request_id,))
                conn.commit()
            except Exception:
                pass
            finally:
                conn.close()


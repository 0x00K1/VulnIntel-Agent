"""Task execution endpoints."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ..core.helpers import _is_contract_schema_probe, _now_iso, _safe_bool, _safe_int, _safe_str
from ..core.config import AGENT_ID
from ..core.state import (
    SUPPORTED_TASK_OPERATIONS,
    TASK_CATALOG,
    TASK_ID_PATTERN,
    VALID_TASK_PRIORITIES,
    async_task_handles,
    task_lock,
    task_store,
)
from ..services.task_execution import (
    _execute_task_operation,
    _run_async_task,
    _supports_async_operation,
    _validate_operation_parameters,
)

router = APIRouter()


def _normalize_task_request(payload: Dict[str, Any]) -> Dict[str, Any]:
    params = payload.get("parameters", {})
    if not isinstance(params, dict):
        params = {}

    task_id = _safe_str(payload.get("task_id", ""))
    if not task_id or not TASK_ID_PATTERN.match(task_id):
        task_id = f"task-{int(time.time() * 1000)}"

    operation = _safe_str(payload.get("operation", "health_check"), "health_check")
    priority = _safe_str(payload.get("priority", "normal"), "normal").lower()
    timeout = _safe_int(payload.get("timeout"), None)

    return {
        "task_id": task_id,
        "operation": operation,
        "parameters": params,
        "user_id": _safe_str(payload.get("user_id", ""), ""),
        "priority": priority,
        "async_mode": _safe_bool(
            payload.get("async", payload.get("async_mode", False)),
            default=False,
        ),
        "timeout": timeout,
    }


@router.get("/tasks/info")
async def tasks_info() -> Dict[str, Any]:
    """List supported task operations for contract-compliant discovery."""
    return {
        "agent_id": AGENT_ID,
        "available_tasks": TASK_CATALOG,
        "total_tasks": len(TASK_CATALOG),
    }


@router.post("/task/cancel")
async def cancel_task(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    payload = payload or {}
    task_id = str(payload.get("task_id", "")).strip()
    if not task_id:
        return {
            "status": "invalid",
            "task_id": "",
            "cancelled": False,
            "message": "task_id is required",
            "updated_at": _now_iso(),
        }

    async with task_lock:
        state = task_store.get(task_id)
        if not state:
            return {
                "status": "not_found",
                "task_id": task_id,
                "cancelled": False,
                "message": "Task not found",
                "updated_at": _now_iso(),
            }

        current_status = str(state.get("status", "failed")).lower()
        operation = state.get("operation", "unknown")
        if current_status in {"completed", "failed", "invalid", "cancelled"}:
            return {
                "status": "already_terminal",
                "task_id": task_id,
                "operation": operation,
                "cancelled": False,
                "message": f"Task is already {current_status}",
                "updated_at": state.get("updated_at", _now_iso()),
            }

        state.update(
            {
                "status": "cancelled",
                "progress": 100,
                "updated_at": _now_iso(),
                "error": {
                    "code": "TASK_CANCELLED",
                    "message": "Task was cancelled by request",
                },
            }
        )
        state.pop("result", None)

    handle = async_task_handles.pop(task_id, None)
    if handle is not None and not handle.done():
        handle.cancel()

    return {
        "status": "cancelled",
        "task_id": task_id,
        "operation": operation,
        "cancelled": True,
        "message": "Task cancelled successfully",
        "updated_at": _now_iso(),
    }


@router.post("/task")
async def run_task(payload: Optional[Dict[str, Any]] = None) -> Any:
    """Execute a task synchronously or asynchronously."""
    payload = payload or {}
    if _is_contract_schema_probe(payload):
        payload = {}

    req = _normalize_task_request(payload)
    started_at = _now_iso()

    if req["priority"] not in VALID_TASK_PRIORITIES:
        return {
            "status": "invalid",
            "task_id": req["task_id"],
            "operation": req["operation"],
            "error": {
                "code": "INVALID_PRIORITY",
                "message": f"priority must be one of {sorted(VALID_TASK_PRIORITIES)}",
                "field": "priority",
            },
            "message": "Task request rejected",
        }

    if req["operation"] not in SUPPORTED_TASK_OPERATIONS:
        return {
            "status": "invalid",
            "task_id": req["task_id"],
            "operation": req["operation"],
            "error": {
                "code": "UNSUPPORTED_OPERATION",
                "message": (
                    f"Unsupported operation: {req['operation']}. "
                    f"Supported: {sorted(SUPPORTED_TASK_OPERATIONS)}"
                ),
                "field": "operation",
            },
            "message": "Task operation is not supported",
        }

    param_error = _validate_operation_parameters(
        req["operation"], req["parameters"], req["user_id"]
    )
    if param_error:
        return {
            "status": "invalid",
            "task_id": req["task_id"],
            "operation": req["operation"],
            "error": param_error,
            "message": "Task request rejected due to invalid parameters",
        }

    if req["async_mode"]:
        if not _supports_async_operation(req["operation"]):
            return {
                "status": "invalid",
                "task_id": req["task_id"],
                "operation": req["operation"],
                "error": {
                    "code": "ASYNC_NOT_SUPPORTED",
                    "message": f"Operation '{req['operation']}' does not support asynchronous execution",
                },
                "message": "Task request rejected",
            }

        async with task_lock:
            task_store[req["task_id"]] = {
                "task_id": req["task_id"],
                "operation": req["operation"],
                "status": "queued",
                "progress": 0,
                "started_at": started_at,
                "updated_at": started_at,
                "user_id": req["user_id"],
            }
        async_handle = asyncio.create_task(
            _run_async_task(
                task_id=req["task_id"],
                operation=req["operation"],
                parameters=req["parameters"],
                user_id=req["user_id"],
            )
        )
        async_task_handles[req["task_id"]] = async_handle
        return JSONResponse(
            status_code=202,
            content={
                "status": "queued",
                "task_id": req["task_id"],
                "operation": req["operation"],
                "message": "Task queued for execution",
                "progress": 0,
                "status_url": f"/task/status/{req['task_id']}",
                "started_at": started_at,
            },
        )

    started_perf = time.perf_counter()
    try:
        coro = _execute_task_operation(
            req["operation"],
            req["parameters"],
            request_user_id=req["user_id"],
        )
        task_timeout = req["timeout"]
        if task_timeout and task_timeout > 0:
            result = await asyncio.wait_for(coro, timeout=task_timeout)
        else:
            result = await coro
        elapsed_ms = round((time.perf_counter() - started_perf) * 1000, 3)
        return {
            "status": "success",
            "task_id": req["task_id"],
            "operation": req["operation"],
            "result": result,
            "execution_time": elapsed_ms,
            "started_at": started_at,
            "completed_at": _now_iso(),
        }
    except asyncio.TimeoutError:
        elapsed_ms = round((time.perf_counter() - started_perf) * 1000, 3)
        return {
            "status": "failed",
            "task_id": req["task_id"],
            "operation": req["operation"],
            "error": {
                "code": "TASK_TIMEOUT",
                "message": f"Task exceeded timeout of {req['timeout']}s",
            },
            "message": "Task timed out",
            "execution_time": elapsed_ms,
            "started_at": started_at,
            "completed_at": _now_iso(),
        }
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - started_perf) * 1000, 3)
        return {
            "status": "failed",
            "task_id": req["task_id"],
            "operation": req["operation"],
            "error": {
                "code": "TASK_EXECUTION_ERROR",
                "message": str(exc),
            },
            "message": "Task execution failed",
            "execution_time": elapsed_ms,
            "started_at": started_at,
            "completed_at": _now_iso(),
        }


@router.get("/task/status/{task_id}")
async def task_status(task_id: str) -> Dict[str, Any]:
    """Fetch task execution status for async task workflows."""
    async with task_lock:
        state = task_store.get(task_id)

    if not state:
        return {
            "task_id": task_id,
            "status": "failed",
            "operation": "unknown",
            "error": {
                "code": "TASK_NOT_FOUND",
                "message": "Task not found",
            },
            "updated_at": _now_iso(),
        }

    response: Dict[str, Any] = {
        "task_id": task_id,
        "status": state.get("status", "failed"),
        "operation": state.get("operation", "unknown"),
        "progress": state.get("progress", 0),
        "started_at": state.get("started_at"),
        "updated_at": state.get("updated_at", _now_iso()),
    }
    if "result" in state:
        response["result"] = state["result"]
    if "error" in state:
        response["error"] = state["error"]
    return response

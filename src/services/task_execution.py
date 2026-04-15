"""Task execution and validation logic."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from ..core.config import AGENT_VERSION
from ..core.helpers import (
    SEVERITY_RANK,
    _current_service_status,
    _database_is_healthy,
    _is_valid_cve_id,
    _normalize_severity,
    _now_iso,
    _safe_int,
    _safe_str,
    _severity_meets_threshold,
    _severity_sort_key,
)
from ..core.state import (
    analytics_manager,
    asset_analyzer,
    async_task_handles,
    cve_fetcher,
    db,
    registration_state,
    task_lock,
    task_store,
    user_manager,
    TASK_CATALOG,
)
from .cve_processing import process_cve

logger = logging.getLogger(__name__)

_VALID_SEVERITIES = {k for k, v in SEVERITY_RANK.items() if v > 0}


def _validate_operation_parameters(
    operation: str,
    parameters: Dict[str, Any],
    request_user_id: str,
) -> Optional[Dict[str, Any]]:
    """
    Validate every parameter for the given operation before execution.
    Returns an error-detail dict if invalid, or None when everything is fine.
    """
    if "user_id" in parameters:
        return {
            "code": "PARAMETER_NOT_ALLOWED",
            "message": (
                "'user_id' must not be included in task parameters. "
                "User identity is resolved automatically from the top-level "
                "'user_id' field of the task request."
            ),
            "field": "parameters.user_id",
        }

    if operation == "health_check":
        check_type = parameters.get("check_type")
        if check_type is not None:
            if _safe_str(check_type, "").lower() not in {"quick", "full"}:
                return {
                    "code": "INVALID_PARAMETER",
                    "message": f"check_type must be 'quick' or 'full', got {check_type!r}",
                    "field": "parameters.check_type",
                }

    elif operation == "cve_sync":
        lh = parameters.get("lookback_hours")
        if lh is not None and _safe_int(lh, None) is None:
            return {
                "code": "INVALID_PARAMETER",
                "message": f"lookback_hours must be an integer, got {lh!r}",
                "field": "parameters.lookback_hours",
            }
        mi = parameters.get("max_items")
        if mi is not None and _safe_int(mi, None) is None:
            return {
                "code": "INVALID_PARAMETER",
                "message": f"max_items must be an integer, got {mi!r}",
                "field": "parameters.max_items",
            }

    elif operation == "analyze_user_assets":
        if not request_user_id:
            return {
                "code": "MISSING_USER_CONTEXT",
                "message": (
                    f"'{operation}' requires a connected user. "
                    "Set 'user_id' at the top-level of the task request "
                    "(not inside 'parameters')."
                ),
                "field": "user_id",
            }
        sev = parameters.get("severity_threshold")
        if sev is not None:
            sev_norm = _safe_str(sev, "").lower()
            if sev_norm and sev_norm not in _VALID_SEVERITIES:
                return {
                    "code": "INVALID_PARAMETER",
                    "message": (
                        f"severity_threshold must be one of "
                        f"{sorted(_VALID_SEVERITIES)}, got {sev!r}"
                    ),
                    "field": "parameters.severity_threshold",
                }
        ld = parameters.get("lookback_days")
        if ld is not None and _safe_int(ld, None) is None:
            return {
                "code": "INVALID_PARAMETER",
                "message": f"lookback_days must be an integer, got {ld!r}",
                "field": "parameters.lookback_days",
            }
        lim = parameters.get("limit")
        if lim is not None and _safe_int(lim, None) is None:
            return {
                "code": "INVALID_PARAMETER",
                "message": f"limit must be an integer, got {lim!r}",
                "field": "parameters.limit",
            }

    elif operation == "lookup_specific_cve":
        cve_id_raw = _safe_str(parameters.get("cve_id", ""), "")
        if not cve_id_raw:
            return {
                "code": "MISSING_REQUIRED_PARAMETER",
                "message": "lookup_specific_cve requires 'cve_id' in parameters",
                "field": "parameters.cve_id",
            }
        if not _is_valid_cve_id(cve_id_raw.upper()):
            return {
                "code": "INVALID_PARAMETER",
                "message": (
                    f"cve_id must follow the format CVE-YYYY-NNNNN (e.g. CVE-2024-1234), "
                    f"got {cve_id_raw!r}"
                ),
                "field": "parameters.cve_id",
            }

    return None


async def _execute_task_operation(
    operation: str,
    parameters: Dict[str, Any],
    request_user_id: str = "",
) -> Dict[str, Any]:
    """Execute a validated task operation."""
    if operation == "health_check":
        check_type = _safe_str(parameters.get("check_type", "quick"), "quick").lower()
        if check_type not in {"quick", "full"}:
            check_type = "quick"
        result: Dict[str, Any] = {
            "status": _current_service_status(),
            "check_type": check_type,
            "components": {
                "database": "healthy" if _database_is_healthy() else "unhealthy",
                "arcp": "healthy" if registration_state["registered"] else "degraded",
                "analytics": "healthy",
            },
            "timestamp": _now_iso(),
        }
        if check_type == "full":
            result["registration_state"] = {
                "registered": registration_state["registered"],
                "access_token_present": registration_state["access_token_present"],
                "last_registration_at": registration_state["last_registration_at"],
                "last_registration_error": registration_state["last_registration_error"],
            }
            result["active_users"] = len(user_manager.get_all_users())
            result["version"] = AGENT_VERSION
        return result

    if operation == "cve_sync":
        lookback_hours = max(1, min(168, _safe_int(parameters.get("lookback_hours"), 24) or 24))
        max_items = max(1, min(250, _safe_int(parameters.get("max_items"), 50) or 50))

        now_utc = datetime.now(timezone.utc)
        start_utc = now_utc - timedelta(hours=lookback_hours)
        start_iso = start_utc.strftime("%Y-%m-%dT%H:%M:%S.000")
        end_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%S.000")

        fetched_cves = await cve_fetcher.fetch_latest_cves(start_iso, end_iso)
        processed = 0
        for cve_data in fetched_cves[:max_items]:
            await process_cve(cve_data)
            processed += 1

        return {
            "processed": True,
            "fetched_items": len(fetched_cves),
            "processed_items": processed,
            "lookback_hours": lookback_hours,
            "max_items": max_items,
        }

    if operation == "analyze_user_assets":
        lookback_days = max(1, min(90, _safe_int(parameters.get("lookback_days"), 30) or 30))
        threshold = _normalize_severity(parameters.get("severity_threshold"), "low")
        limit = max(1, min(1000, _safe_int(parameters.get("limit"), 100) or 100))
        return await analyze_user_assets(
            user_id=request_user_id,
            lookback_days=lookback_days,
            severity_threshold=threshold,
            limit=limit,
        )

    if operation == "lookup_specific_cve":
        cve_id = _safe_str(parameters.get("cve_id", ""), "")
        return await _lookup_specific_cve(cve_id=cve_id, user_id=request_user_id)

    raise ValueError(f"Unsupported operation: {operation}")


async def _run_async_task(
    task_id: str, operation: str, parameters: Dict[str, Any], user_id: str
) -> None:
    started_at = _now_iso()
    async with task_lock:
        state = task_store.get(task_id, {})
        state.update(
            {
                "task_id": task_id,
                "operation": operation,
                "status": "processing",
                "progress": 10,
                "started_at": started_at,
                "updated_at": started_at,
                "user_id": user_id,
            }
        )
        task_store[task_id] = state

    param_error = _validate_operation_parameters(operation, parameters, user_id)
    if param_error:
        async with task_lock:
            task_store[task_id].update(
                {
                    "status": "failed",
                    "progress": 100,
                    "error": {
                        "code": param_error["code"],
                        "message": param_error["message"],
                        "field": param_error.get("field"),
                    },
                    "updated_at": _now_iso(),
                }
            )
        return

    try:
        await asyncio.sleep(0.1)
        result = await _execute_task_operation(operation, parameters, request_user_id=user_id)
        completed_at = _now_iso()
        async with task_lock:
            task_store[task_id].update(
                {
                    "status": "completed",
                    "progress": 100,
                    "result": result,
                    "updated_at": completed_at,
                }
            )
    except asyncio.CancelledError:
        async with task_lock:
            task_state = task_store.get(task_id, {})
            if str(task_state.get("status", "")).lower() != "cancelled":
                task_store[task_id].update(
                    {
                        "status": "cancelled",
                        "progress": 100,
                        "updated_at": _now_iso(),
                        "error": {
                            "code": "TASK_CANCELLED",
                            "message": "Task was cancelled",
                        },
                    }
                )
        raise
    except Exception as exc:
        async with task_lock:
            task_store[task_id].update(
                {
                    "status": "failed",
                    "progress": 100,
                    "error": {
                        "code": "TASK_EXECUTION_ERROR",
                        "message": str(exc),
                    },
                    "updated_at": _now_iso(),
                }
            )
    finally:
        async_task_handles.pop(task_id, None)


def _supports_async_operation(operation: str) -> bool:
    for task in TASK_CATALOG:
        if str(task.get("operation", "")).strip() == operation:
            return bool(task.get("supports_async", True))
    return False


# ---------------------------------------------------------------------------
# analyze_user_assets + _lookup_specific_cve (moved from main.py)
# ---------------------------------------------------------------------------

async def analyze_user_assets(
    user_id: str,
    lookback_days: int = 30,
    severity_threshold: str = "low",
    limit: int = 100,
) -> Dict[str, Any]:
    """Analyze a user's assets and return structured related-CVE results."""
    try:
        user_profile = user_manager.get_user_profile(user_id)
        if not user_profile:
            return {
                "processed": False,
                "user_id": user_id,
                "message": "user_not_found",
                "timestamp": _now_iso(),
            }

        threshold = _normalize_severity(severity_threshold, "low")
        lookback_days = max(1, min(90, int(lookback_days)))
        limit = max(1, min(1000, int(limit)))

        user_assets = user_profile.registration.assets or []
        normalized_assets, skipped_assets = asset_analyzer.normalize_user_assets(user_assets)

        if not normalized_assets:
            return {
                "processed": True,
                "user_id": user_id,
                "lookback_days": lookback_days,
                "severity_threshold": threshold,
                "total_assets_submitted": len(user_assets),
                "total_assets_analyzed": 0,
                "skipped_assets": skipped_assets,
                "total_cves_evaluated": 0,
                "total_related_cves": 0,
                "severity_distribution": {},
                "per_asset_summary": [],
                "related_cves": [],
                "message": "no_valid_assets_to_analyze",
                "timestamp": _now_iso(),
            }

        recent_cves = await db.get_recent_cves(days=lookback_days)
        per_asset_summary_map: Dict[str, Dict[str, Any]] = {
            asset["label"]: {
                "asset": asset["label"],
                "related_cve_count": 0,
                "cve_ids": [],
            }
            for asset in normalized_assets
        }
        severity_distribution: Dict[str, int] = {}
        related_cves: List[Dict[str, Any]] = []
        evaluated_count = 0

        custom_keywords = [
            kw.lower().strip()
            for kw in (user_profile.registration.custom_keywords or [])
            if isinstance(kw, str) and kw.strip()
        ]

        for cve in recent_cves:
            severity = _normalize_severity(cve.get("severity"), "unknown")
            if not _severity_meets_threshold(severity, threshold):
                continue

            evaluated_count += 1
            match = asset_analyzer.match_cve_to_normalized_assets(
                cve, normalized_assets, skipped_assets
            )

            if not match["is_related"] and custom_keywords:
                cve_text = " ".join(
                    [
                        str(cve.get("description", "")),
                        str(cve.get("cve_id", "")),
                    ]
                ).lower()
                matched_keywords = [kw for kw in custom_keywords if kw in cve_text]
                if matched_keywords:
                    match = {
                        "is_related": True,
                        "matched_assets": [f"keyword:{kw}" for kw in matched_keywords],
                        "match_reasons": {
                            f"keyword:{kw}": [
                                f"CVE description matches custom keyword '{kw}'"
                            ]
                            for kw in matched_keywords
                        },
                        "skipped_assets": match.get("skipped_assets", []),
                    }

            if not match["is_related"]:
                continue

            cve_id = _safe_str(cve.get("cve_id", ""), "")
            if not cve_id:
                continue

            severity_distribution[severity] = severity_distribution.get(severity, 0) + 1
            related_entry = {
                "cve_id": cve_id,
                "severity": severity,
                "cvss_score": cve.get("cvss_score"),
                "published_date": cve.get("published_date"),
                "description": cve.get("description", ""),
                "matched_assets": match["matched_assets"],
                "match_reasons": match["match_reasons"],
            }
            related_cves.append(related_entry)

            for asset_label in match["matched_assets"]:
                summary_entry = per_asset_summary_map.setdefault(
                    asset_label,
                    {"asset": asset_label, "related_cve_count": 0, "cve_ids": []},
                )
                if cve_id not in summary_entry["cve_ids"]:
                    summary_entry["cve_ids"].append(cve_id)
                    summary_entry["related_cve_count"] += 1

            try:
                await analytics_manager.record_vulnerability_discovery(
                    cve_id, severity, match["matched_assets"], user_id
                )
            except Exception:
                pass

            if len(related_cves) >= limit:
                break

        related_cves.sort(
            key=lambda item: (
                _severity_sort_key(item.get("severity", "unknown")),
                float(item.get("cvss_score", 0.0) or 0.0),
            ),
            reverse=True,
        )
        per_asset_summary = sorted(
            per_asset_summary_map.values(),
            key=lambda item: item["related_cve_count"],
            reverse=True,
        )

        logger.info(
            "Asset analysis completed for user %s: %d related CVEs",
            user_id,
            len(related_cves),
        )
        return {
            "processed": True,
            "user_id": user_id,
            "lookback_days": lookback_days,
            "severity_threshold": threshold,
            "total_assets_submitted": len(user_assets),
            "total_assets_analyzed": len(normalized_assets),
            "skipped_assets": skipped_assets,
            "total_cves_evaluated": evaluated_count,
            "total_related_cves": len(related_cves),
            "severity_distribution": severity_distribution,
            "per_asset_summary": per_asset_summary,
            "related_cves": related_cves[:limit],
            "timestamp": _now_iso(),
        }

    except Exception as e:
        logger.error("❌ Asset analysis failed: %s", e)
        return {
            "processed": False,
            "user_id": user_id,
            "message": f"asset_analysis_failed: {e}",
            "timestamp": _now_iso(),
        }


async def _lookup_specific_cve(
    cve_id: str,
    user_id: str = "",
) -> Dict[str, Any]:
    normalized_cve_id = _safe_str(cve_id, "").upper()
    if not _is_valid_cve_id(normalized_cve_id):
        raise ValueError("cve_id must follow CVE-YYYY-NNNN format")

    cve_record = await db.get_cve(normalized_cve_id)
    source = "database"

    if not cve_record:
        fetched = await cve_fetcher.fetch_cve_by_id(normalized_cve_id)
        if fetched:
            cve_record = fetched
            source = "nvd_live"
            await db.store_cve(fetched)

    if not cve_record:
        return {
            "found": False,
            "cve_id": normalized_cve_id,
            "message": "CVE not found",
        }

    result: Dict[str, Any] = {
        "found": True,
        "source": source,
        "cve": cve_record,
    }

    user_id = _safe_str(user_id, "")
    if user_id:
        user_profile = user_manager.get_user_profile(user_id)
        if not user_profile:
            result["relevance"] = {
                "user_id": user_id,
                "is_related": False,
                "matched_assets": [],
                "match_reasons": {},
                "error": "user_not_found",
            }
        else:
            match = asset_analyzer.match_cve_to_assets(
                cve_record, user_profile.registration.assets
            )
            result["relevance"] = {
                "user_id": user_id,
                "is_related": match["is_related"],
                "matched_assets": match["matched_assets"],
                "match_reasons": match["match_reasons"],
                "skipped_assets": match.get("skipped_assets", []),
            }

    return result

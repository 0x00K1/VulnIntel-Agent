"""Shared utility functions for VulnIntel Agent."""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timezone
from typing import Any, List, Optional

from .config import DB_PATH


# ---------------------------------------------------------------------------
# Timestamp helpers
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _to_iso_timestamp(value: Any) -> Optional[str]:
    if isinstance(value, datetime):
        return value.isoformat()
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    try:
        if " " in raw and "T" not in raw:
            return datetime.strptime(raw, "%Y-%m-%d %H:%M:%S").isoformat()
        return datetime.fromisoformat(raw).isoformat()
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Safe type coercion
# ---------------------------------------------------------------------------

def _safe_str(value: Any, default: str = "") -> str:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped if stripped else default
    if isinstance(value, (int, float, bool)):
        return str(value)
    return default


def _safe_int(value: Any, default: Optional[int] = None) -> Optional[int]:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except (TypeError, ValueError):
            return default
    return default


def _safe_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "on"}:
            return True
        if normalized in {"0", "false", "no", "off"}:
            return False
    return default


# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------

SEVERITY_RANK = {
    "unknown": 0,
    "none": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _normalize_severity(value: Any, default: str = "unknown") -> str:
    severity = _safe_str(value, default).lower()
    return severity if severity in SEVERITY_RANK else default


def _severity_meets_threshold(severity: str, threshold: str) -> bool:
    return SEVERITY_RANK.get(_normalize_severity(severity), 0) >= SEVERITY_RANK.get(
        _normalize_severity(threshold), 0
    )


def _severity_sort_key(severity: str) -> int:
    return SEVERITY_RANK.get(_normalize_severity(severity), 0)


def _is_valid_cve_id(cve_id: str) -> bool:
    return bool(re.match(r"^CVE-\d{4}-\d{4,}$", cve_id))


# ---------------------------------------------------------------------------
# Contract / payload helpers
# ---------------------------------------------------------------------------

def _is_contract_schema_probe(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    for value in payload.values():
        if isinstance(value, dict) and "type" in value and "description" in value:
            return True
    return False


# ---------------------------------------------------------------------------
# Health checks
# ---------------------------------------------------------------------------

def _database_is_healthy() -> bool:
    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("SELECT 1")
        return True
    except Exception:
        return False


def _current_service_status() -> str:
    from .state import registration_state

    if not _database_is_healthy():
        return "unhealthy"
    return "healthy" if registration_state["registered"] else "degraded"


def _contract_status_recommendations() -> List[str]:
    from .state import registration_state

    recommendations: List[str] = []
    if not _database_is_healthy():
        recommendations.append("Database health check failed. Verify DB_PATH and storage.")
    if not registration_state["registered"]:
        recommendations.append("ARCP registration degraded. Automatic re-registration is active.")
    if not recommendations:
        recommendations.append("System operating normally.")
    return recommendations

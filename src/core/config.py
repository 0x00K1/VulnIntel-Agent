"""Configuration for VulnIntel Agent."""

import os
from typing import List
from urllib.parse import urlparse


def _parse_bool(name: str, default: bool) -> bool:
    """Parse a boolean environment variable."""
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(name: str, default: int) -> int:
    """Parse an integer environment variable with safe fallback."""
    value = os.getenv(name)
    if value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_csv(name: str, default_list: List[str]) -> List[str]:
    """Parse a comma-separated environment variable list."""
    value = os.getenv(name)
    if value is None:
        return list(default_list)
    parsed = [item.strip() for item in value.split(",") if item.strip()]
    return parsed or list(default_list)


# Agent identification
AGENT_ID = os.getenv("AGENT_ID", "vulnintel-001")
AGENT_TYPE = os.getenv("AGENT_TYPE", "security")
AGENT_KEY = os.getenv("AGENT_KEY", "test-agent-001")
AGENT_NAME = os.getenv("AGENT_NAME", "VulnIntel Agent")
AGENT_VERSION = os.getenv("AGENT_VERSION", "2.0.0")
AGENT_OWNER = os.getenv("AGENT_OWNER", "AegisMesh System")
AGENT_CONTEXT_BRIEF = (
        "Advanced vulnerability intelligence with CVE monitoring, asset-aware risk "
        "scoring, and security alert orchestration."
)
AGENT_AI_CONTEXT = """
VulnIntel Agent - AI Context

Purpose:
- Monitor CVE intelligence, map CVEs to user assets, compute risk, and deliver security alerts.

Core Endpoints:
- GET /health
    Returns basic service health.
- GET /health/detailed
    Returns component-level health.
- GET /tasks/info
    Returns:
    {
        "agent_id": "...",
        "available_tasks": [...],
        "total_tasks": number
    }
- POST /task
    Request:
    {
        "task_id": "string",
        "operation": "health_check|cve_sync|analyze_user_assets|lookup_specific_cve",
        "parameters": {...},
        "priority": "low|normal|high|urgent",
        "async": false,
        "user_id": "string",
        "timeout": 30
    }
- GET /task/status/{task_id}
    Returns async task state.

Task Operations:
- health_check
    Optional params:
    - check_type: quick|full
- cve_sync
    Optional params:
    - max_items: integer
    - lookback_hours: integer
- analyze_user_assets
    Optional params:
    - lookback_days: integer (1-90)
    - severity_threshold: low|medium|high|critical
    - limit: integer (1-1000)
    Notes:
    - Uses top-level user_id from task request to resolve the user profile.
- lookup_specific_cve
    Required params:
    - cve_id: string (CVE-YYYY-NNNN)
    Notes:
    - Includes relevance checks against the calling user's assets.

Execution Semantics:
- Use /tasks/info to discover supported operations before /task.
- For long-running work set async=true and poll /task/status/{task_id}.
- execution_time is reported in milliseconds.

Desktop Integration:
- Sends user-targeted alerts to Desktop endpoints (/agent/alerts, /agent/user/status).
- Performs user-alive checks before alert batch delivery.

Error Handling:
- Invalid operation: status=invalid, error.code=UNSUPPORTED_OPERATION.
- Invalid priority: status=invalid, error.code=INVALID_PRIORITY.
- Runtime failures: status=failed, error.code=TASK_EXECUTION_ERROR.

Multi-Agent Orchestration Hints:
- Call this agent when the workflow needs CVE enrichment, asset risk scoring, or alert decisions.
""".strip()

# Network configuration
HOST = os.getenv("HOST", "localhost")
PORT = _parse_int("PORT", 8010)
METRICS_PORT = _parse_int("METRICS_PORT", 8003)

# Agent endpoint for ARCP registration
ENDPOINT_URL = os.getenv("ENDPOINT_URL", f"http://localhost:{PORT}")

# External service URLs
ARCP_URL = os.getenv("ARCP_URL", "http://localhost:8001")

# ARCP transport and security settings
ARCP_FALLBACK_URLS = _parse_csv(
    "ARCP_FALLBACK_URLS",
    ["https://localhost", "http://host.docker.internal", "https://host.docker.internal"],
)
ARCP_VERIFY_SSL = _parse_bool("ARCP_VERIFY_SSL", False)
ARCP_HOST_HEADER = os.getenv("ARCP_HOST_HEADER", "localhost")
_parsed_arcp_url = urlparse(ARCP_URL)
_default_dpop_scheme = _parsed_arcp_url.scheme or "http"
ARCP_DPOP_SCHEME = os.getenv("ARCP_DPOP_SCHEME", _default_dpop_scheme)
ARCP_DPOP_HOST = os.getenv("ARCP_DPOP_HOST", ARCP_HOST_HEADER)
ARCP_REQUEST_TIMEOUT = _parse_int("ARCP_REQUEST_TIMEOUT", 30)

# TPR polling and validation payload settings
TPR_POLL_TIMEOUT_SECONDS = _parse_int("TPR_POLL_TIMEOUT_SECONDS", 300)
TPR_POLL_INTERVAL_SECONDS = _parse_int("TPR_POLL_INTERVAL_SECONDS", 2)
CONTAINER_IMAGE_PRIMARY = os.getenv(
    "CONTAINER_IMAGE_PRIMARY", "aegismesh-vulnintel:latest"
)
CONTAINER_IMAGE_FALLBACK = os.getenv("CONTAINER_IMAGE_FALLBACK", "busybox:latest")

# Database
DB_PATH = os.getenv("DB_PATH", "/data/vulnintel.db")

# API configuration
NVD_API_KEY = os.getenv("NVD_API_KEY", "")
NVD_API_BASE_URL = os.getenv(
    "NVD_API_BASE_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0"
)
MITRE_API_BASE_URL = os.getenv(
    "MITRE_API_BASE_URL", "https://cveawg.mitre.org/api/cve"
)

# Backward-compatible aliases
# CVE monitoring configuration
CVE_FETCH_INTERVAL = _parse_int("CVE_FETCH_INTERVAL", 900)  # 15 minutes

# Alert configuration
ALERT_RATE_LIMIT_PER_HOUR = _parse_int(
    "ALERT_RATE_LIMIT_PER_HOUR", _parse_int("MAX_ALERTS_PER_HOUR", 10)
)
MAX_ALERTS_PER_HOUR = ALERT_RATE_LIMIT_PER_HOUR

# CVE Fetching Configuration
# CVE_DAYS_LOOKBACK controls the rolling window used by get_recent_cves
# to retrieve stored CVEs for asset-matching analysis.
CVE_DAYS_LOOKBACK = _parse_int("CVE_DAYS_LOOKBACK", 7)

# HTTP Client Configuration
REQUEST_TIMEOUT = _parse_int("REQUEST_TIMEOUT", 30)
MAX_RETRIES = _parse_int("MAX_RETRIES", 3)
RETRY_DELAY = _parse_int("RETRY_DELAY", 5)

# Logging
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

# =============================================================================
# DESKTOP HTTP SERVER — PATH CONSTANTS
# See agents/DESKTOP_HTTP_CONTRACT.md for full schema and usage.
# Base URL comes from user_endpoint stored per user (e.g. http://host.docker.internal:8080).
# Usage: f"{user_endpoint}{DESKTOP_PATH_ALERTS}"
# =============================================================================
DESKTOP_PATH_ALERTS               = "/agent/alerts"
DESKTOP_PATH_USER_STATUS          = "/agent/user/status"
DESKTOP_PATH_CONNECTION_RESPONSE  = "/agent/connection/response"
DESKTOP_PATH_NOTIFICATIONS        = "/agent/notifications"
DESKTOP_PATH_HEALTH               = "/health"

"""Global service instances, Prometheus metrics, and shared mutable state."""

from __future__ import annotations

import asyncio
import re
from datetime import datetime
from typing import Any, Dict

from prometheus_client import Counter, Gauge, Histogram, REGISTRY

from .config import ARCP_URL
from .database import Database
from ..services.user_manager import UserManager
from ..services.asset_analyzer import AssetAnalyzer
from ..services.alert_service import AlertService
from ..services.cve_fetcher import CVEFetcher
from .arcp_client import ARCPClient
from .analytics_manager import AnalyticsManager

# ---------------------------------------------------------------------------
# Prometheus — clear registry to avoid duplicates on reload
# ---------------------------------------------------------------------------

REGISTRY._collector_to_names.clear()
REGISTRY._names_to_collectors.clear()

metrics_suffix = str(int(datetime.now().timestamp()))
requests_counter = Counter(
    f"vulnintel_requests_total_{metrics_suffix}",
    "Total requests",
    ["method", "endpoint", "status"],
)
cve_processing_duration = Histogram(
    f"vulnintel_cve_processing_duration_seconds_{metrics_suffix}",
    "CVE processing duration",
)
alert_generation_duration = Histogram(
    f"vulnintel_alert_generation_duration_seconds_{metrics_suffix}",
    "Alert generation duration",
)
active_users_gauge = Gauge(
    f"vulnintel_active_users_{metrics_suffix}",
    "Number of active users",
)
vulnerabilities_discovered = Counter(
    f"vulnintel_vulnerabilities_discovered_{metrics_suffix}",
    "Vulnerabilities discovered",
    ["severity"],
)
alerts_sent_counter = Counter(
    f"vulnintel_alerts_sent_total_{metrics_suffix}",
    "Total alerts sent",
    ["severity", "channel"],
)

# ---------------------------------------------------------------------------
# Service instances
# ---------------------------------------------------------------------------

db = Database()
user_manager = UserManager()
asset_analyzer = AssetAnalyzer()
arcp_client = ARCPClient(ARCP_URL)
analytics_manager = AnalyticsManager()
alert_service = AlertService(database=db, user_manager=user_manager)
cve_fetcher = CVEFetcher(db)

# ---------------------------------------------------------------------------
# In-memory stores
# ---------------------------------------------------------------------------

pending_responses: Dict[str, Any] = {}
task_store: Dict[str, Dict[str, Any]] = {}
async_task_handles: Dict[str, asyncio.Task[Any]] = {}

# ---------------------------------------------------------------------------
# Async locks
# ---------------------------------------------------------------------------

registration_lock = asyncio.Lock()
task_lock = asyncio.Lock()
connection_lock = asyncio.Lock()

# ---------------------------------------------------------------------------
# Task constants
# ---------------------------------------------------------------------------

TASK_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_-]+$")
VALID_TASK_PRIORITIES = {"low", "normal", "high", "urgent"}
SUPPORTED_TASK_OPERATIONS = {
    "health_check",
    "cve_sync",
    "analyze_user_assets",
    "lookup_specific_cve",
}

TASK_CATALOG = [
    {
        "operation": "health_check",
        "description": "Run internal health diagnostics and return component status",
        "parameters": {
            "required": [],
            "optional": ["check_type"],
            "schema": {
                "check_type": {
                    "type": "string",
                    "description": "quick|full diagnostics mode",
                }
            },
        },
        "examples": [{"check_type": "quick"}],
        "endpoint": "/task",
        "supports_async": True,
        "estimated_duration": "100ms-2s",
        "requires_auth": False,
    },
    {
        "operation": "cve_sync",
        "description": "Fetch latest CVEs and process a one-shot synchronization run",
        "parameters": {
            "required": [],
            "optional": ["max_items", "lookback_hours"],
            "schema": {
                "max_items": {"type": "integer", "description": "Maximum CVEs to process"},
                "lookback_hours": {
                    "type": "integer",
                    "description": "Time window for fetching CVEs",
                },
            },
        },
        "examples": [{"max_items": 25, "lookback_hours": 24}],
        "endpoint": "/task",
        "supports_async": True,
        "estimated_duration": "2s-60s",
        "requires_auth": False,
    },
    {
        "operation": "analyze_user_assets",
        "description": "Run asset-based vulnerability analysis for the calling user",
        "parameters": {
            "required": [],
            "optional": ["lookback_days", "severity_threshold", "limit"],
            "schema": {
                "lookback_days": {
                    "type": "integer",
                    "description": "How many days of CVEs to analyze (1-90, default 30)",
                },
                "severity_threshold": {
                    "type": "string",
                    "description": "Minimum severity filter: low|medium|high|critical (default low)",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of related CVEs to return (1-1000, default 100)",
                },
            },
            "note": "User identity is resolved automatically from the top-level 'user_id' request field.",
        },
        "examples": [
            {
                "lookback_days": 30,
                "severity_threshold": "medium",
                "limit": 100,
            }
        ],
        "endpoint": "/task",
        "supports_async": True,
        "estimated_duration": "1s-20s",
        "requires_auth": False,
    },
    {
        "operation": "lookup_specific_cve",
        "description": "Lookup a specific CVE; automatically checks relevance against the calling user's assets",
        "parameters": {
            "required": ["cve_id"],
            "optional": [],
            "schema": {
                "cve_id": {
                    "type": "string",
                    "description": "CVE identifier, e.g. CVE-2024-1234",
                },
            },
            "note": "User identity for relevance check is resolved automatically from the top-level 'user_id' request field.",
        },
        "examples": [{"cve_id": "CVE-2024-3094"}],
        "endpoint": "/task",
        "supports_async": True,
        "estimated_duration": "200ms-5s",
        "requires_auth": False,
    },
]

# ---------------------------------------------------------------------------
# Runtime state
# ---------------------------------------------------------------------------

registration_state: Dict[str, Any] = {
    "registered": False,
    "last_registration_error": None,
    "access_token_present": False,
    "last_registration_at": None,
}

service_health: Dict[str, Any] = {
    "status": "starting",
    "components": {},
    "last_update": datetime.now(),
    "start_time": datetime.now(),
}

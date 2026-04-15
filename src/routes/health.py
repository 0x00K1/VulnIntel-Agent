"""Health and service-info endpoints."""

from __future__ import annotations

import time
from typing import Any, Dict, Optional

from fastapi import APIRouter
from fastapi.responses import PlainTextResponse
from prometheus_client import generate_latest

from ..core.config import AGENT_ID, AGENT_NAME, AGENT_TYPE, AGENT_VERSION, AGENT_AI_CONTEXT, ENDPOINT_URL
from ..core.helpers import _contract_status_recommendations, _current_service_status, _database_is_healthy, _now_iso
from ..models.analytics import SystemHealthMetrics
from ..models.registration import AgentCapability, AgentFeature
from ..core.state import analytics_manager, arcp_client, cve_fetcher, registration_state, service_health

router = APIRouter()


@router.get("/")
async def root():
    """Root endpoint with service information."""
    return {
        "service": AGENT_NAME,
        "version": AGENT_VERSION,
        "status": _current_service_status(),
        "agent_id": AGENT_ID,
        "capabilities": [cap.value for cap in AgentCapability],
        "features": [feature.value for feature in AgentFeature],
        "api_docs": "/docs",
        "health": "/health/detailed",
        "metrics": "/metrics",
    }


@router.get("/info")
async def info():
    """Compatibility endpoint used by older healthchecks and tooling."""
    return {
        "agent_id": AGENT_ID,
        "agent_type": AGENT_TYPE,
        "capabilities": [cap.value for cap in AgentCapability],
        "features": [feature.value for feature in AgentFeature],
        "ai_context": AGENT_AI_CONTEXT,
        "status": _current_service_status(),
        "version": AGENT_VERSION,
        "registration_state": registration_state,
    }


@router.get("/ping")
async def ping():
    """Ping endpoint for health monitoring and service discovery."""
    start = time.perf_counter()
    return {
        "status": "pong",
        "agent_id": AGENT_ID,
        "timestamp": _now_iso(),
        "response_time": f"{(time.perf_counter() - start) * 1000:.2f}ms",
    }


@router.get("/health")
async def health():
    """Simple health check endpoint."""
    return {
        "status": _current_service_status(),
        "agent_id": AGENT_ID,
        "timestamp": _now_iso(),
    }


@router.get("/health/detailed")
async def detailed_health_check():
    """Comprehensive health check with detailed system status."""
    health_metrics: Optional[SystemHealthMetrics] = None
    performance_metrics: Dict[str, Any] = {}
    detailed_error: Optional[str] = None
    cve_feed_health: Dict[str, Any] = dict(
        service_health.get("components", {}).get("cve_feeds") or {}
    )

    try:
        health_metrics = await analytics_manager.generate_system_health_metrics()
        performance_metrics = analytics_manager.get_real_time_metrics()
    except Exception as e:
        detailed_error = str(e)

    if not cve_feed_health:
        try:
            cve_feed_health = await cve_fetcher.validate_api_connections()
            service_health["components"]["cve_feeds"] = cve_feed_health
        except Exception as e:
            cve_feed_health = {
                "status": "unhealthy",
                "nvd_reachable": False,
                "mitre_reachable": False,
                "last_check": _now_iso(),
            }
            if detailed_error is None:
                detailed_error = str(e)

    arcp_metrics = arcp_client.get_metrics()
    status_value = _current_service_status()
    db_healthy = _database_is_healthy()
    components = {
        "database": {"status": "healthy" if db_healthy else "unhealthy", "last_check": _now_iso()},
        "analytics": {"status": "healthy", "last_check": _now_iso()},
        "metrics": {"status": "healthy", "last_check": _now_iso()},
        "arcp": {
            "status": "healthy" if registration_state["registered"] else "degraded",
            "last_check": _now_iso(),
        },
    }

    response: Dict[str, Any] = {
        "status": status_value,
        "timestamp": _now_iso(),
        "version": AGENT_VERSION,
        "agent_id": AGENT_ID,
        "components": components,
        "performance": performance_metrics or analytics_manager.get_real_time_metrics(),
        "external_services": {
            "arcp": {
                "status": arcp_metrics.registration_status,
                "total_requests": arcp_metrics.total_requests,
                "success_rate": arcp_metrics.successful_requests
                / max(arcp_metrics.total_requests, 1),
                "last_heartbeat": (
                    arcp_metrics.last_heartbeat.isoformat()
                    if arcp_metrics.last_heartbeat
                    else None
                ),
                "access_token_present": registration_state["access_token_present"],
                "last_registration_at": registration_state["last_registration_at"],
            },
            "cve_feeds": cve_feed_health,
        },
        "system_metrics": health_metrics.model_dump() if health_metrics else {},
        "recommendations": _contract_status_recommendations(),
    }
    if detailed_error:
        response["error"] = detailed_error
    return response


@router.get("/metrics", response_class=PlainTextResponse)
async def get_prometheus_metrics():
    """Get Prometheus metrics."""
    return generate_latest().decode("utf-8")

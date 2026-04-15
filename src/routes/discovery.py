"""ARCP communication and agent-discovery endpoints."""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException

from ..core.config import AGENT_ID, AGENT_VERSION
from ..core.helpers import _now_iso
from ..models.registration import AgentCapability, AgentFeature
from ..core.state import analytics_manager, arcp_client, requests_counter

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get("/search/agents")
async def search_agents_local(
    query: str = "",
    search_type: str = "basic",
    user_id: Optional[str] = None,
    max_results: int = 10,
):
    """Search for other agents via ARCP service (local fallback)."""
    start_time = datetime.now()

    try:
        agents = await arcp_client.search_agents(query, max_results) if query else []

        response_time = (datetime.now() - start_time).total_seconds() * 1000
        await analytics_manager.record_performance_metrics(
            True, response_time, "agent_search"
        )

        return {
            "agents": agents or [],
            "search_type": "basic_arcp",
            "query": query,
            "total_results": len(agents) if agents else 0,
            "processing_time": response_time,
        }

    except Exception as e:
        logger.error("❌ Agent search failed: %s", e)
        await analytics_manager.record_performance_metrics(False, 0.0, "agent_search")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/agents/{agent_id}/heartbeat")
async def agent_heartbeat(agent_id: str):
    """Agent heartbeat endpoint for ARCP communication."""
    try:
        requests_counter.labels(
            method="POST", endpoint="/agents/heartbeat", status="success"
        ).inc()

        return {
            "agent_id": agent_id,
            "status": "alive",
            "timestamp": _now_iso(),
            "uptime": "running",
            "version": AGENT_VERSION,
            "capabilities": [cap.value for cap in AgentCapability],
            "features": [feature.value for feature in AgentFeature],
        }
    except Exception as e:
        requests_counter.labels(
            method="POST", endpoint="/agents/heartbeat", status="error"
        ).inc()
        raise HTTPException(status_code=500, detail=f"Heartbeat failed: {str(e)}")


@router.post("/agents/{agent_id}/metrics")
async def agent_metrics(agent_id: str, metrics_data: dict):
    """Agent metrics endpoint for ARCP communication."""
    try:
        requests_counter.labels(
            method="POST", endpoint="/agents/metrics", status="success"
        ).inc()

        await analytics_manager.record_performance_metrics(True, 0.0, "arcp_metrics")

        return {
            "status": "received",
            "agent_id": agent_id,
            "timestamp": _now_iso(),
            "processed": True,
        }
    except Exception as e:
        requests_counter.labels(
            method="POST", endpoint="/agents/metrics", status="error"
        ).inc()
        raise HTTPException(
            status_code=500, detail=f"Metrics processing failed: {str(e)}"
        )


@router.post("/agents/report-metrics/{agent_id}")
async def report_metrics(agent_id: str, metrics_data: dict):
    """Alternative metrics reporting endpoint."""
    try:
        requests_counter.labels(
            method="POST", endpoint="/agents/report-metrics", status="success"
        ).inc()

        await analytics_manager.record_performance_metrics(True, 0.0, "arcp_report")

        return {
            "status": "reported",
            "agent_id": agent_id,
            "timestamp": _now_iso(),
            "processed": True,
        }
    except Exception as e:
        requests_counter.labels(
            method="POST", endpoint="/agents/report-metrics", status="error"
        ).inc()
        raise HTTPException(
            status_code=500, detail=f"Metrics reporting failed: {str(e)}"
        )

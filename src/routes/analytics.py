"""Analytics endpoints."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..models.analytics import TimeRange
from ..core.state import analytics_manager

router = APIRouter()


@router.get("/analytics/performance")
async def get_performance_analytics(time_range: str = "1d"):
    """Get comprehensive performance analytics."""
    try:
        time_range_enum = TimeRange(time_range)
        performance_metrics = await analytics_manager.generate_performance_report(
            time_range_enum
        )
        return performance_metrics.model_dump()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/analytics/users/{user_id}")
async def get_user_analytics(user_id: str, time_range: str = "7d"):
    """Get user-specific analytics."""
    try:
        time_range_enum = TimeRange(time_range)
        user_analytics = await analytics_manager.generate_user_analytics(
            user_id, time_range_enum
        )
        return user_analytics.model_dump()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/analytics/trends")
async def get_vulnerability_trends(time_range: str = "30d"):
    """Get vulnerability trend analysis."""
    try:
        time_range_enum = TimeRange(time_range)
        trends = await analytics_manager.generate_vulnerability_trends(time_range_enum)
        return trends.model_dump()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

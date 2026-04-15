"""HTTP route modules for VulnIntel Agent."""

from fastapi import APIRouter

from .health import router as health_router
from .tasks import router as tasks_router
from .connection import router as connection_router
from .analytics import router as analytics_router
from .discovery import router as discovery_router
from .admin import router as admin_router

all_routers: list[APIRouter] = [
    health_router,
    tasks_router,
    connection_router,
    analytics_router,
    discovery_router,
    admin_router,
]

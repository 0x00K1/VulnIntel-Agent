"""
VulnIntel Agent — Application entry-point v2.0.0
Thin orchestrator: creates the FastAPI app, wires lifespan, includes routers.
"""

import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import datetime

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import start_http_server

from ..core.config import AGENT_ID, HOST, LOG_LEVEL, METRICS_PORT, PORT
from ..core.helpers import _current_service_status

# -- Re-export symbols used by tests & external callers --------------------
# state (service instances, stores, metrics, locks, task constants)
from ..core.state import (  # noqa: F401
    active_users_gauge,
    alert_service,
    alerts_sent_counter,
    analytics_manager,
    arcp_client,
    asset_analyzer,
    async_task_handles,
    cve_fetcher,
    cve_processing_duration,
    db,
    pending_responses,
    registration_lock,
    registration_state,
    requests_counter,
    service_health,
    task_lock,
    task_store,
    user_manager,
    vulnerabilities_discovered,
    SUPPORTED_TASK_OPERATIONS,
    TASK_CATALOG,
    TASK_ID_PATTERN,
    VALID_TASK_PRIORITIES,
)

# services
from ..services.registration import register_with_arcp  # noqa: F401
from ..services.cve_processing import process_cve, find_affected_users  # noqa: F401
from ..services.alert_generation import generate_alert, calculate_risk_score  # noqa: F401
from ..services.task_execution import (  # noqa: F401
    _validate_operation_parameters,
    _execute_task_operation,
    _run_async_task,
    _supports_async_operation,
    analyze_user_assets,
    _lookup_specific_cve,
)

# background tasks
from ..background.tasks import (  # noqa: F401
    background_monitoring,
    heartbeat_task,
    analytics_collection_task,
    health_monitoring_task,
    retry_pending_responses,
)

# routes
from ..routes import all_routers

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Startup / shutdown lifecycle for FastAPI v2.0.0."""
    try:
        logger.info("🚀 Starting VulnIntel Agent v2.0.0...")

        logger.info("📊 Initializing analytics manager...")
        await analytics_manager.initialize()
        service_health["components"]["analytics"] = {
            "status": "healthy",
            "last_check": datetime.now(),
        }

        logger.info("💾 Initializing database...")
        await db.init_database()
        service_health["components"]["database"] = {
            "status": "healthy",
            "last_check": datetime.now(),
        }

        logger.info("📈 Starting metrics server...")
        start_http_server(METRICS_PORT)
        service_health["components"]["metrics"] = {
            "status": "healthy",
            "last_check": datetime.now(),
        }

        logger.info("🔗 Scheduling ARCP registration...")
        service_health["components"]["arcp"] = {
            "status": "degraded",
            "last_check": datetime.now(),
        }
        asyncio.create_task(register_with_arcp())

        logger.info("🔄 Starting background tasks...")
        asyncio.create_task(background_monitoring())
        asyncio.create_task(heartbeat_task())
        asyncio.create_task(analytics_collection_task())
        asyncio.create_task(health_monitoring_task())
        asyncio.create_task(retry_pending_responses())

        service_health["status"] = _current_service_status()
        service_health["last_update"] = datetime.now()

        logger.info("✅ VulnIntel Agent v2.0.0 ready on %s:%s", HOST, PORT)

    except Exception as e:
        logger.error("❌ Startup failed: %s", e)
        service_health["status"] = "unhealthy"
        service_health["error"] = str(e)
        raise

    yield

    logger.info("🛑 Shutting down VulnIntel Agent...")
    try:
        await arcp_client.close()
        await analytics_manager.close()
        await alert_service.cleanup()
        await cve_fetcher.close()
        await db.close()
        logger.info("✅ Shutdown completed successfully")
    except Exception as e:
        logger.error("❌ Shutdown error: %s", e)


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------
app = FastAPI(
    title="VulnIntel Agent",
    description="Advanced Vulnerability Intelligence Agent for AegisMesh v2.0.0",
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

for _router in all_routers:
    app.include_router(_router)

# ---------------------------------------------------------------------------
# CLI entry-point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    uvicorn.run(app, host=HOST, port=PORT)


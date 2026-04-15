"""Long-running background loops for VulnIntel Agent."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict

import httpx

from ..core.config import (
    AGENT_ID,
    CVE_FETCH_INTERVAL,
    DESKTOP_PATH_CONNECTION_RESPONSE,
)
from ..core.helpers import _current_service_status, _now_iso
from ..models.analytics import TimeRange
from ..services.cve_processing import process_cve
from ..services.registration import _build_metrics_payload, register_with_arcp
from ..core.state import (
    active_users_gauge,
    analytics_manager,
    arcp_client,
    cve_fetcher,
    cve_processing_duration,
    db,
    pending_responses,
    registration_state,
    service_health,
    user_manager,
)

logger = logging.getLogger(__name__)


async def heartbeat_task() -> None:
    """Send heartbeat and metrics, retrying registration with backoff when needed."""
    retry_delay = 15.0
    next_retry_at = 0.0

    while True:
        if not registration_state["registered"] and arcp_client.has_access_token:
            last_error_text = str(
                registration_state.get("last_registration_error") or ""
            ).lower()
            auth_error_markers = (
                "no arcp access token",
                "unauthorized",
                "forbidden",
                "(401)",
                "(403)",
                "invalid or expired token",
            )
            if any(marker in last_error_text for marker in auth_error_markers):
                arcp_client.clear_access_token()
            else:
                registration_state["registered"] = True
                registration_state["access_token_present"] = True
                registration_state["last_registration_error"] = None
                service_health["components"]["arcp"] = {
                    "status": "healthy",
                    "last_check": datetime.now(),
                }
                service_health["status"] = _current_service_status()
                service_health["last_update"] = datetime.now()

        if registration_state["registered"]:
            pass
        elif arcp_client.has_access_token:
            registration_state["access_token_present"] = True
        else:
            registration_state["access_token_present"] = False

        if not registration_state["registered"]:
            now_monotonic = time.monotonic()
            if now_monotonic >= next_retry_at:
                success = await register_with_arcp()
                if success:
                    retry_delay = 15.0
                    next_retry_at = 0.0
                else:
                    next_retry_at = now_monotonic + retry_delay
                    retry_delay = min(retry_delay * 2.0, 300.0)
            await asyncio.sleep(5)
            continue

        try:
            metrics_payload = _build_metrics_payload()
        except Exception as exc:
            logger.warning("⚠️ Metrics payload build failed: %s", exc)
            registration_state["access_token_present"] = arcp_client.has_access_token
            registration_state["last_registration_error"] = (
                f"metrics payload build failed: {exc}"
            )
            service_health["components"]["arcp"] = {
                "status": "degraded",
                "last_check": datetime.now(),
            }
            service_health["status"] = _current_service_status()
            service_health["last_update"] = datetime.now()
            await analytics_manager.record_performance_metrics(False, 0.0, "heartbeat")
            await asyncio.sleep(30)
            continue

        try:
            await arcp_client.update_heartbeat(AGENT_ID)
            await arcp_client.update_metrics(AGENT_ID, metrics_payload)

            registration_state["access_token_present"] = arcp_client.has_access_token
            registration_state["last_registration_error"] = None
            service_health["components"]["arcp"] = {
                "status": "healthy",
                "last_check": datetime.now(),
            }
            service_health["status"] = _current_service_status()
            service_health["last_update"] = datetime.now()
            await analytics_manager.record_performance_metrics(True, 50.0, "heartbeat")
        except Exception as exc:
            logger.warning("⚠️ Heartbeat/metrics update failed: %s", exc)
            error_text = str(exc).lower()
            should_reregister = any(
                token in error_text
                for token in (
                    "no arcp access token",
                    "unauthorized",
                    "forbidden",
                    "(401)",
                    "(403)",
                )
            )
            if should_reregister:
                registration_state["registered"] = False
                arcp_client.clear_access_token()
            registration_state["last_registration_error"] = str(exc)
            registration_state["access_token_present"] = arcp_client.has_access_token
            service_health["components"]["arcp"] = {
                "status": "degraded",
                "last_check": datetime.now(),
            }
            service_health["status"] = _current_service_status()
            service_health["last_update"] = datetime.now()
            await analytics_manager.record_performance_metrics(False, 0.0, "heartbeat")

        await asyncio.sleep(30)


async def background_monitoring() -> None:
    """Background monitoring with AI-powered threat analysis."""
    last_reset_date = datetime.now(timezone.utc).date()
    while True:
        try:
            start_time = datetime.now()

            current_date = datetime.now(timezone.utc).date()
            if current_date != last_reset_date:
                try:
                    await db.cleanup_old_data(days_to_keep=0)
                    logger.info("🗑️ Purged previous-day CVEs; starting fresh for new day")
                except Exception as purge_err:
                    logger.warning("⚠️ Could not purge old CVEs: %s", purge_err)
                last_reset_date = current_date

            now_utc = datetime.now(timezone.utc)
            start_of_day = now_utc.replace(hour=0, minute=0, second=0, microsecond=0)
            start_iso = start_of_day.strftime("%Y-%m-%dT%H:%M:%S.000")
            end_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%S.000")

            with cve_processing_duration.time():
                new_cves = await cve_fetcher.fetch_latest_cves(start_iso, end_iso)
                for cve_data in new_cves:
                    await process_cve(cve_data)

            try:
                await analytics_manager.generate_vulnerability_trends(TimeRange.DAY)
            except Exception as trend_error:
                logger.warning("⚠️ Trend analysis temporarily unavailable: %s", trend_error)

            await analytics_manager.generate_system_health_metrics()

            processing_time = (datetime.now() - start_time).total_seconds()
            logger.info(
                "🔍 Processed %d CVEs in %.2fs", len(new_cves), processing_time
            )

            await analytics_manager.record_performance_metrics(
                True, processing_time * 1000, "background_monitoring"
            )

            try:
                cve_metrics: Dict[str, Any] = {
                    "operation": "cve_processing",
                    "timestamp": datetime.now().isoformat(),
                    "cves_processed": len(new_cves),
                    "processing_time": processing_time,
                    "success": True,
                }
                await arcp_client.update_metrics(AGENT_ID, cve_metrics)
            except Exception:
                pass

        except Exception as e:
            logger.error("❌ Background monitoring error: %s", e)
            await analytics_manager.record_performance_metrics(
                False, 0.0, "background_monitoring"
            )
            try:
                await arcp_client.update_metrics(
                    AGENT_ID,
                    {
                        "operation": "cve_processing",
                        "timestamp": datetime.now().isoformat(),
                        "success": False,
                        "error": str(e),
                    },
                )
            except Exception:
                pass

        await asyncio.sleep(CVE_FETCH_INTERVAL)


async def analytics_collection_task() -> None:
    """Background task for analytics collection."""
    while True:
        try:
            all_users = user_manager.get_all_users()
            active_users_gauge.set(len(all_users))
        except Exception as e:
            logger.error("❌ Analytics collection error: %s", e)

        await asyncio.sleep(300)


async def health_monitoring_task() -> None:
    """Background health monitoring."""
    while True:
        try:
            service_health["components"]["arcp"] = {
                "status": "healthy" if registration_state["registered"] else "degraded",
                "last_check": _now_iso(),
            }
            service_health["components"]["cve_feeds"] = (
                await cve_fetcher.validate_api_connections()
            )
            service_health["status"] = _current_service_status()
            service_health["last_update"] = datetime.now()

        except Exception as e:
            logger.error("❌ Health monitoring error: %s", e)

        await asyncio.sleep(60)


async def retry_pending_responses() -> None:
    """Background task for retrying pending responses."""
    while True:
        try:
            pending_copy = pending_responses.copy()
            for user_id, requirements in pending_copy.items():
                user_endpoint = await user_manager.get_user_endpoint(user_id)
                if not user_endpoint:
                    continue

                candidates: list[str] = []
                try:
                    from urllib.parse import urlparse

                    parsed = urlparse(user_endpoint)
                    base = f"{parsed.scheme}://{parsed.netloc}"
                    candidates.append(base)
                    if parsed.hostname == "host.docker.internal":
                        candidates.append(
                            base.replace(
                                "host.docker.internal",
                                "host.containers.internal",
                            )
                        )
                        try:
                            import subprocess
                            import re

                            route = subprocess.check_output(
                                "ip route", shell=True, text=True
                            )
                            route_match = re.search(r"default via ([0-9.]+)", route)
                            if route_match:
                                gw_ip = route_match.group(1)
                                candidates.append(
                                    base.replace("host.docker.internal", gw_ip)
                                )
                        except Exception:
                            pass
                except Exception:
                    candidates.append(user_endpoint)

                seen: set[str] = set()
                unique_candidates = []
                for c in candidates:
                    if c not in seen:
                        unique_candidates.append(c)
                        seen.add(c)

                async with httpx.AsyncClient() as client:
                    sent_ok = False
                    for cand in unique_candidates:
                        try:
                            await client.post(
                                f"{cand}{DESKTOP_PATH_CONNECTION_RESPONSE}",
                                json=requirements,
                                timeout=10.0,
                            )
                            logger.info(
                                "✅ Sent requirements to user %s via %s",
                                user_id,
                                cand,
                            )
                            sent_ok = True
                            break
                        except Exception as send_err:
                            logger.warning(
                                "⚠️ Could not deliver requirements via %s: %s",
                                cand,
                                send_err,
                            )

                    if not sent_ok:
                        pending_responses[user_id] = requirements

        except Exception as e:
            logger.error("❌ Retry pending responses error: %s", e)

        await asyncio.sleep(300)

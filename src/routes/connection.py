"""User connection management endpoints."""

from __future__ import annotations

import asyncio
import logging
import re
import secrets
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

import httpx
from fastapi import APIRouter

from ..core.config import (
    AGENT_ID,
    AGENT_TYPE,
    DESKTOP_PATH_CONNECTION_RESPONSE,
    ENDPOINT_URL,
)
from ..core.helpers import _is_contract_schema_probe, _now_iso, _safe_str, _to_iso_timestamp
from ..models.registration import (
    AgentCapability,
    AgentRegistration,
    RegistrationResponse,
    UserRegistration,
)
from ..core.state import (
    active_users_gauge,
    analytics_manager,
    db,
    pending_responses,
    requests_counter,
    user_manager,
)
from ..services.task_execution import analyze_user_assets

router = APIRouter()
logger = logging.getLogger(__name__)


@router.post("/connection/request")
async def handle_connection_request(payload: Dict[str, Any]):
    """Handle connection request from ARCP public API."""
    registration_template = AgentRegistration(
        agent_id=AGENT_ID,
        endpoint=ENDPOINT_URL,
        health_endpoint=f"{ENDPOINT_URL}/health/detailed",
        metrics_endpoint=f"{ENDPOINT_URL}/metrics",
    )

    requirements = {
        "status": "requirements_needed",
        "message": "Client requirements are available",
        "agent_id": AGENT_ID,
        "agent_type": AGENT_TYPE,
        "requirements": registration_template.requirements.model_dump(),
    }

    if _is_contract_schema_probe(payload):
        return requirements

    try:
        user_id = _safe_str(payload.get("user_id", ""), "")
        user_endpoint = _safe_str(payload.get("user_endpoint", ""), "")
        user_display_name = _safe_str(
            payload.get("user_display_name", "Unknown User"), "Unknown User"
        )
        connection_type = _safe_str(
            payload.get("connection_type", "external_app"), "external_app"
        )
        request_source = _safe_str(
            payload.get("request_source", "arcp_public_api"), "arcp_public_api"
        )

        if not user_id or not user_endpoint:
            return {
                "status": "rejected",
                "message": "user_id and user_endpoint are required",
                "agent_id": AGENT_ID,
            }

        logger.info(
            "📡 Connection request from user %s (%s) at %s",
            user_id,
            user_display_name,
            user_endpoint,
        )

        candidates: list[str] = []
        try:
            from urllib.parse import urlparse

            parsed = urlparse(user_endpoint)
            base = f"{parsed.scheme}://{parsed.netloc}"
            candidates.append(base)
            if parsed.hostname == "host.docker.internal":
                candidates.append(
                    base.replace("host.docker.internal", "host.containers.internal")
                )
                try:
                    import subprocess

                    route = subprocess.check_output("ip route", shell=True, text=True)
                    match = re.search(r"default via ([0-9.]+)", route)
                    if match:
                        gw_ip = match.group(1)
                        candidates.append(
                            base.replace("host.docker.internal", gw_ip)
                        )
                except Exception:
                    pass
        except Exception:
            candidates.append(user_endpoint)

        seen: set[str] = set()
        unique_candidates = [c for c in candidates if c not in seen and not seen.add(c)]  # type: ignore[func-returns-value]

        async with httpx.AsyncClient() as client:
            sent_ok = False
            for candidate in unique_candidates:
                try:
                    await client.post(
                        f"{candidate}{DESKTOP_PATH_CONNECTION_RESPONSE}",
                        json=requirements,
                        timeout=10.0,
                    )
                    logger.info("✅ Sent requirements to user %s via %s", user_id, candidate)
                    sent_ok = True
                    break
                except Exception as send_err:
                    logger.warning(
                        "⚠️ Could not deliver requirements via %s: %s",
                        candidate,
                        send_err,
                    )

            if not sent_ok:
                pending_responses[user_id] = requirements

        return {
            "status": "connection_request_received",
            "message": "Requirements sent to user",
            "agent_id": AGENT_ID,
        }

    except Exception as exc:
        logger.error("❌ Connection request handler failed: %s", exc)
        return {
            "status": "rejected",
            "message": f"Failed to process connection request: {exc}",
            "agent_id": AGENT_ID,
        }


async def register_user_with_validation(
    user_id: str, registration_data: Dict[str, Any]
) -> RegistrationResponse:
    """Independent user registration function with comprehensive validation."""
    try:
        try:
            registration = UserRegistration(**registration_data)
        except Exception as e:
            return RegistrationResponse(
                status="rejected",
                message=f"Invalid registration data: {str(e)}",
                user_id=user_id,
                registration_id=f"invalid_{int(datetime.now().timestamp())}",
                recommended_actions=[
                    "Please check your configuration and try again",
                    "Ensure all required fields are provided",
                ],
            )

        response = await user_manager.register_user_comprehensive(registration)

        if response.status == "connected":
            try:
                active_users_gauge.inc()
            except Exception:
                pass

            await analytics_manager.record_user_activity(
                user_id,
                "connection_established",
                {"assets_count": len(registration.assets)},
            )

            auth_key = secrets.token_hex(32)
            auth_stored = await user_manager.store_auth_key(user_id, auth_key)
            if auth_stored:
                response.agent_token = auth_key

            user_endpoint = await user_manager.get_user_endpoint(user_id)
            if user_endpoint:
                logger.info(
                    "✅ User %s endpoint confirmed for alert delivery: %s",
                    user_id,
                    user_endpoint,
                )

            asyncio.create_task(analyze_user_assets(user_id))

            response.capabilities_enabled = [cap.value for cap in AgentCapability]
            response.recommended_actions.extend(
                [
                    f"Agent ID: {AGENT_ID} is now monitoring your assets",
                    "Check analytics dashboard for real-time insights",
                ]
            )

        return response

    except Exception as e:
        logger.error("❌ Registration validation failed for user %s: %s", user_id, e)
        return RegistrationResponse(
            status="error",
            message=f"Registration failed due to internal error: {str(e)}",
            user_id=user_id,
            registration_id=f"error_{int(datetime.now().timestamp())}",
            recommended_actions=[
                "Please try again later",
                "Contact support if the problem persists",
            ],
        )


@router.post("/connection/configure")
async def configure_connection(
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Configure a user connection."""
    start_time = datetime.now()
    config = config or {}

    if _is_contract_schema_probe(config):
        return {
            "status": "pending",
            "message": "Connection configuration schema acknowledged",
            "user_id": "contract-probe-user",
            "registration_id": f"probe_{int(time.time())}",
            "recommended_actions": [
                "Submit real user registration data to complete connection"
            ],
            "timestamp": _now_iso(),
        }

    user_id = _safe_str(config.get("user_id", ""), "")
    registration_data = config.get("registration")
    user_endpoint = _safe_str(config.get("user_endpoint", ""), "")

    if not user_id or not isinstance(registration_data, dict):
        requests_counter.labels(
            method="POST",
            endpoint="/connection/configure",
            status="rejected",
        ).inc()
        return {
            "status": "rejected",
            "message": "Missing user_id or registration data",
            "user_id": user_id,
            "registration_id": f"invalid_{int(time.time())}",
            "recommended_actions": [
                "Provide user_id and registration object",
                "Verify payload structure and retry",
            ],
            "timestamp": _now_iso(),
        }

    try:
        if not user_endpoint:
            user_endpoint = _safe_str(registration_data.get("user_endpoint", ""), "")

        if user_endpoint:
            registration_data["user_endpoint"] = user_endpoint

        response_model = await register_user_with_validation(user_id, registration_data)
        response_payload = response_model.model_dump()
        response_payload["timestamp"] = (
            _to_iso_timestamp(response_payload.get("timestamp")) or _now_iso()
        )

        response_time = (datetime.now() - start_time).total_seconds() * 1000
        await analytics_manager.record_performance_metrics(
            response_payload.get("status") in {"connected", "pending"},
            response_time,
            "connection_configure",
        )
        requests_counter.labels(
            method="POST",
            endpoint="/connection/configure",
            status=_safe_str(response_payload.get("status"), "error"),
        ).inc()

        return response_payload

    except Exception as e:
        logger.error("❌ Connection configuration failed: %s", e)
        requests_counter.labels(
            method="POST",
            endpoint="/connection/configure",
            status="error",
        ).inc()
        return {
            "status": "error",
            "message": f"Unexpected error occurred: {e}",
            "user_id": user_id,
            "registration_id": f"error_{int(time.time())}",
            "recommended_actions": [
                "Please try again later",
                "Contact support if the problem persists",
            ],
            "timestamp": _now_iso(),
        }


@router.get("/connection/status/{user_id}")
async def get_connection_status(user_id: str):
    """Check connection status for a user."""
    try:
        registration = await user_manager.get_user_registration(user_id)

        if registration:
            recent_alerts: List[Dict[str, Any]] = []
            tracked_cves: List[str] = []

            try:
                recent_alerts = await db.get_user_alerts(user_id, limit=10)
            except Exception:
                pass

            try:
                tracked_cves = await db.get_tracked_cves(user_id)
            except Exception:
                pass

            response: Dict[str, Any] = {
                "status": "connected",
                "user_id": user_id,
                "assets_monitored": len(registration["assets"]),
                "registration_date": _to_iso_timestamp(
                    registration.get("registration_date")
                ),
                "last_activity": (
                    _to_iso_timestamp(registration.get("last_alert_sent"))
                    or _to_iso_timestamp(registration.get("endpoint_last_updated"))
                ),
                "requirements": registration["requirements"],
                "recent_alerts": recent_alerts,
                "tracked_cves": tracked_cves,
                "tracked_cve_count": len(tracked_cves),
                "message": "User is connected",
            }
            if not response["registration_date"]:
                response.pop("registration_date", None)
            if not response["last_activity"]:
                response.pop("last_activity", None)
            return response
        else:
            return {
                "status": "not_connected",
                "user_id": user_id,
                "message": "User not found",
            }

    except Exception:
        return {
            "status": "not_connected",
            "user_id": user_id,
            "message": "Connection status unavailable",
        }


@router.post("/connection/disconnect")
async def disconnect_user(data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Handle user disconnection requests and contract-schema probes."""
    data = data or {}
    if _is_contract_schema_probe(data):
        return {
            "status": "disconnected",
            "message": "Disconnect endpoint available",
            "timestamp": _now_iso(),
        }

    user_id = _safe_str(data.get("user_id", ""), "")
    if not user_id:
        return {
            "status": "error",
            "message": "user_id required",
            "timestamp": _now_iso(),
        }

    try:
        existing = await user_manager.get_user_registration(user_id)
        if not existing:
            return {
                "status": "not_found",
                "user_id": user_id,
                "message": "User not found",
                "timestamp": _now_iso(),
            }

        success = await user_manager.remove_user_registration(user_id)
        if success:
            try:
                await user_manager.remove_auth_key(user_id)
            except Exception:
                pass
            try:
                active_users_gauge.dec()
            except Exception:
                pass
            pending_responses.pop(user_id, None)
            logger.info("🔌 User %s disconnected and removed from DB", user_id)
            return {
                "status": "disconnected",
                "user_id": user_id,
                "message": "User disconnected",
                "timestamp": _now_iso(),
            }

        return {
            "status": "error",
            "user_id": user_id,
            "message": "Failed to remove user registration",
            "timestamp": _now_iso(),
        }
    except Exception as exc:
        logger.error("Failed to remove user %s: %s", user_id, exc)
        return {
            "status": "error",
            "user_id": user_id,
            "message": "internal error",
            "timestamp": _now_iso(),
        }


@router.post("/connection/notify")
async def connection_notify(
    data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Handle agent-to-agent connection notification via ARCP."""
    data = data or {}
    if _is_contract_schema_probe(data):
        return {
            "status": "notified",
            "message": "Connection notification endpoint is available",
            "agent_endpoint": ENDPOINT_URL,
            "timestamp": _now_iso(),
            "next_step": "Proceed with /connection/request for user onboarding",
        }

    requester_agent_id = _safe_str(data.get("agent_id", ""), "")
    requester_endpoint = _safe_str(data.get("agent_endpoint", ""), "")

    if not requester_agent_id or not requester_endpoint:
        return {
            "status": "rejected",
            "message": "agent_id and agent_endpoint are required",
            "timestamp": _now_iso(),
            "next_step": "Include valid agent_id and agent_endpoint fields",
        }

    return {
        "status": "accepted",
        "message": f"Connection notification accepted from {requester_agent_id}",
        "agent_endpoint": ENDPOINT_URL,
        "timestamp": _now_iso(),
        "next_step": "Use /connection/request to start client connection flow",
    }

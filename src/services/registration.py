"""ARCP registration helper."""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Dict, List

from ..core.config import (
    AGENT_AI_CONTEXT,
    AGENT_CONTEXT_BRIEF,
    AGENT_ID,
    AGENT_KEY,
    AGENT_NAME,
    AGENT_OWNER,
    AGENT_TYPE,
    AGENT_VERSION,
    CONTAINER_IMAGE_PRIMARY,
    ENDPOINT_URL,
    TPR_POLL_INTERVAL_SECONDS,
    TPR_POLL_TIMEOUT_SECONDS,
)
from ..core.arcp_client import ARCPRequestError, TPRValidationFailed
from ..core.helpers import _current_service_status, _now_iso
from ..models.registration import AgentCapability, AgentRegistration
from ..core.state import arcp_client, registration_lock, registration_state, service_health

logger = logging.getLogger(__name__)


def _build_registration_payload() -> Dict[str, Any]:
    registration_data = AgentRegistration(
        agent_id=AGENT_ID,
        agent_type=AGENT_TYPE,
        endpoint=ENDPOINT_URL,
        health_endpoint=f"{ENDPOINT_URL}/health/detailed",
        metrics_endpoint=f"{ENDPOINT_URL}/metrics",
        name=AGENT_NAME,
        owner=AGENT_OWNER,
        version=AGENT_VERSION,
        context_brief=AGENT_CONTEXT_BRIEF,
        ai_context=AGENT_AI_CONTEXT,
        api_key=None,
    )
    payload = registration_data.model_dump(mode="json", exclude_none=True)
    payload["capabilities"] = [cap.value for cap in registration_data.capabilities]
    payload["features"] = [feature.value for feature in registration_data.features]
    payload["requirements"] = registration_data.requirements.model_dump(mode="json")
    payload["agent_key"] = AGENT_KEY
    return payload


def _build_validation_payload(capabilities: List[str]) -> Dict[str, Any]:
    return {
        "agent_id": AGENT_ID,
        "agent_type": AGENT_TYPE,
        "endpoint": ENDPOINT_URL,
        "capabilities": capabilities,
        "communication_mode": "remote",
        "version": AGENT_VERSION,
    }


def _build_metrics_payload() -> Dict[str, Any]:
    from ..core.state import analytics_manager, user_manager

    uptime = (datetime.now() - service_health.get("start_time", datetime.now())).total_seconds()
    metrics_snapshot: Dict[str, Any] = {}
    try:
        metrics_snapshot = analytics_manager.get_real_time_metrics() or {}
    except Exception:
        metrics_snapshot = {}

    total_requests = int(metrics_snapshot.get("total_requests", 0))
    success_rate = float(metrics_snapshot.get("success_rate", 1.0))
    avg_response_ms = float(metrics_snapshot.get("avg_response_time", 0.0))
    processed_requests = int(total_requests * success_rate)
    failed_requests = max(0, total_requests - processed_requests)
    error_rate = failed_requests / max(total_requests, 1)
    avg_response_seconds = min(max(avg_response_ms / 1000.0, 0.0), 3600.0)

    reputation_score = 0.0
    if total_requests > 0:
        reputation_from_success = success_rate * 8.0
        speed_factor = max(0.0, (1000.0 - min(avg_response_ms, 1000.0)) / 1000.0)
        reputation_from_speed = speed_factor * 2.0
        reputation_score = min(10.0, reputation_from_success + reputation_from_speed)

    return {
        "agent_id": AGENT_ID,
        "total_requests": total_requests,
        "requests_processed": processed_requests,
        "success_rate": success_rate,
        "error_rate": error_rate,
        "avg_response_time": avg_response_seconds,
        "average_response_time": avg_response_seconds,
        "last_active": _now_iso(),
        "reputation_score": reputation_score,
        "uptime": uptime,
        "active_users": len(user_manager.get_all_users()),
        "agent_status": _current_service_status(),
    }


async def register_with_arcp() -> bool:
    """Register with ARCP using secure TPR (temp token -> validate -> register)."""
    async with registration_lock:
        if registration_state["registered"]:
            return True

        registration_payload = _build_registration_payload()
        capabilities = registration_payload.get("capabilities", [])
        validation_payload = _build_validation_payload(
            capabilities if isinstance(capabilities, list) else []
        )

        try:
            # Attestation is best-effort: if the ARCP server doesn't support
            # it or returns an error, proceed without attestation evidence.
            try:
                challenge = await arcp_client.request_attestation_challenge(AGENT_ID)
                challenge_id = str(challenge.get("challenge_id", ""))
                nonce = str(challenge.get("nonce", ""))
                if challenge_id and nonce:
                    validation_payload["attestation"] = arcp_client.build_software_attestation(
                        challenge_id=challenge_id,
                        nonce=nonce,
                    )
                    logger.info("🔐 Attestation challenge acquired")
                else:
                    logger.warning("⚠️ Attestation challenge response missing fields, skipping attestation")
            except Exception as att_exc:
                logger.warning("⚠️ Attestation challenge unavailable, registering without attestation: %s", att_exc)

            validation_payload["sbom"] = arcp_client.build_minimal_cyclonedx_sbom(
                component_name=AGENT_NAME,
                version=AGENT_VERSION,
            )
            validation_payload["container_image"] = CONTAINER_IMAGE_PRIMARY
            validation_payload["is_containerized"] = True

            response = await arcp_client.register_with_tpr(
                registration_payload=registration_payload,
                validation_payload=validation_payload,
                poll_timeout=float(TPR_POLL_TIMEOUT_SECONDS),
                poll_interval=float(TPR_POLL_INTERVAL_SECONDS),
            )

            registration_state["registered"] = True
            registration_state["last_registration_error"] = None
            registration_state["access_token_present"] = arcp_client.has_access_token
            registration_state["last_registration_at"] = _now_iso()

            service_health["components"]["arcp"] = {
                "status": "healthy",
                "last_check": datetime.now(),
            }
            service_health["status"] = _current_service_status()
            service_health["last_update"] = datetime.now()

            logger.info("✅ ARCP registration successful: %s", response.get("status", "ok"))
            return True

        except (ARCPRequestError, TPRValidationFailed) as exc:
            registration_state["registered"] = False
            registration_state["last_registration_error"] = str(exc)
            registration_state["access_token_present"] = arcp_client.has_access_token
            service_health["components"]["arcp"] = {
                "status": "degraded",
                "last_check": datetime.now(),
            }
            service_health["status"] = _current_service_status()
            service_health["last_update"] = datetime.now()
            logger.warning("⚠️ ARCP registration failed: %s", exc)
            return False

        except Exception as exc:
            registration_state["registered"] = False
            registration_state["last_registration_error"] = str(exc)
            registration_state["access_token_present"] = arcp_client.has_access_token
            service_health["components"]["arcp"] = {
                "status": "degraded",
                "last_check": datetime.now(),
            }
            service_health["status"] = _current_service_status()
            service_health["last_update"] = datetime.now()
            logger.exception("❌ Unexpected ARCP registration failure: %s", exc)
            return False

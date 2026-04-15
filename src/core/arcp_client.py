"""ARCP integration client — thin adapter wrapping the arcp-py library."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import time
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from arcp import (
    ARCPClient as _LibraryClient,
    ARCPError as _LibraryARCPError,
    RegistrationError as _LibraryRegistrationError,
    SearchError as _LibrarySearchError,
)

from .config import (
    ARCP_DPOP_HOST,
    ARCP_DPOP_SCHEME,
    ARCP_HOST_HEADER,
    ARCP_REQUEST_TIMEOUT,
    ARCP_URL,
    ARCP_VERIFY_SSL,
    CONTAINER_IMAGE_PRIMARY,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Backward-compatible exception aliases
# ---------------------------------------------------------------------------

class ARCPRequestError(Exception):
    """Raised when ARCP request processing fails."""


class TPRValidationFailed(Exception):
    """Raised when TPR compliance validation fails."""


# ---------------------------------------------------------------------------
# Local metrics dataclass (not available in the library)
# ---------------------------------------------------------------------------

@dataclass
class ARCPMetrics:
    """Lightweight ARCP interaction metrics for health reporting."""

    total_requests: int = 0
    successful_requests: int = 0
    failed_requests: int = 0
    avg_response_time: float = 0.0
    last_heartbeat: Optional[datetime] = None
    registration_status: str = "unregistered"
    auth_token: Optional[str] = None
    token_expires_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Adapter
# ---------------------------------------------------------------------------

class ARCPClient(_LibraryClient):
    """Vulnintel adapter around the ``arcp-py`` library client.

    Adds local metrics tracking, convenience properties used by the rest of
    the vulnintel codebase, and helper builders for SBOM / attestation.
    """

    def __init__(self, arcp_url: str = ARCP_URL) -> None:
        super().__init__(
            base_url=arcp_url,
            timeout=float(max(1, ARCP_REQUEST_TIMEOUT)),
            verify_ssl=ARCP_VERIFY_SSL,
        )
        self._local_metrics = ARCPMetrics()
        self._dpop_private_key = Ed25519PrivateKey.generate()
        self._dpop_jwk = self._build_dpop_public_jwk()

    async def _ensure_client(self):
        """Override to inject Host header so ARCP TrustedHostMiddleware accepts requests."""
        await super()._ensure_client()
        if self._client and ARCP_HOST_HEADER:
            self._client.headers["Host"] = ARCP_HOST_HEADER

    # -- DPoP helpers -------------------------------------------------------

    _DPOP_ENDPOINTS = frozenset({
        "/auth/agent/validate_compliance",
        "/agents/register",
    })

    def _build_dpop_public_jwk(self) -> Dict[str, str]:
        public_bytes = self._dpop_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        x_coord = base64.urlsafe_b64encode(public_bytes).rstrip(b"=").decode("ascii")
        return {"kty": "OKP", "crv": "Ed25519", "x": x_coord}

    def _generate_dpop_proof(
        self, method: str, path: str, access_token: Optional[str] = None,
    ) -> str:
        htu = f"{ARCP_DPOP_SCHEME}://{ARCP_DPOP_HOST}{path}"
        claims: Dict[str, Any] = {
            "jti": str(uuid.uuid4()),
            "htm": method.upper(),
            "htu": htu,
            "iat": int(time.time()),
        }
        if access_token:
            digest = hashlib.sha256(access_token.encode("utf-8")).digest()
            claims["ath"] = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        return jwt.encode(
            claims,
            self._dpop_private_key,
            algorithm="EdDSA",
            headers={"typ": "dpop+jwt", "alg": "EdDSA", "jwk": self._dpop_jwk},
        )

    async def _request(
        self,
        method: str,
        endpoint: str,
        json_data: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        auth_required: bool = True,
        public_api: bool = False,
    ) -> Dict[str, Any]:
        """Override to inject DPoP proof header for endpoints that require it."""
        path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
        if path in self._DPOP_ENDPOINTS:
            headers = dict(headers or {})
            headers["DPoP"] = self._generate_dpop_proof(
                method=method,
                path=path,
                access_token=self._access_token,
            )
        return await super()._request(
            method=method,
            endpoint=endpoint,
            json_data=json_data,
            params=params,
            headers=headers,
            auth_required=auth_required,
            public_api=public_api,
        )

    # -- convenience properties ---------------------------------------------

    @property
    def has_access_token(self) -> bool:
        return bool(self._access_token)

    def clear_access_token(self) -> None:
        self._access_token = None
        self._token_expires_at = None

    # -- local metrics ------------------------------------------------------

    def get_metrics(self) -> ARCPMetrics:
        self._local_metrics.auth_token = self._access_token
        self._local_metrics.token_expires_at = self._token_expires_at
        return self._local_metrics

    def _record_local(self, elapsed_ms: float, success: bool) -> None:
        self._local_metrics.total_requests += 1
        if success:
            self._local_metrics.successful_requests += 1
        else:
            self._local_metrics.failed_requests += 1
        prev = max(0, self._local_metrics.total_requests - 1)
        self._local_metrics.avg_response_time = (
            (self._local_metrics.avg_response_time * prev) + elapsed_ms
        ) / max(1, self._local_metrics.total_requests)

    # -- static helpers (SBOM / attestation) --------------------------------

    @staticmethod
    def build_minimal_cyclonedx_sbom(component_name: str, version: str) -> str:
        return json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.4",
                "version": 1,
                "metadata": {
                    "component": {"name": component_name, "version": version}
                },
                "components": [],
            },
            separators=(",", ":"),
        )

    @staticmethod
    def build_software_attestation(
        challenge_id: str, nonce: str
    ) -> Dict[str, Any]:
        return {
            "challenge_id": challenge_id,
            "nonce": nonce,
            "type": "software",
        }

    # -- TPR registration (delegates to library) ----------------------------

    async def register_with_tpr(
        self,
        registration_payload: Dict[str, Any],
        validation_payload: Dict[str, Any],
        poll_timeout: Optional[float] = None,
        poll_interval: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Run the full Three-Phase Registration via the arcp-py library."""
        agent_id = str(registration_payload.get("agent_id", ""))
        agent_key = str(registration_payload.get("agent_key", ""))
        if not agent_id or not agent_key:
            raise ARCPRequestError(
                "Registration payload must include agent_id and agent_key"
            )

        self._local_metrics.registration_status = "registering"
        start = time.perf_counter()

        try:
            await super().register_agent(
                agent_id=agent_id,
                name=str(registration_payload.get("name", agent_id)),
                agent_type=str(registration_payload.get("agent_type", "specialist")),
                endpoint=str(registration_payload.get("endpoint", "")),
                capabilities=registration_payload.get("capabilities", []),
                context_brief=str(registration_payload.get("context_brief", "")),
                version=str(registration_payload.get("version", "0.0.0")),
                owner=str(registration_payload.get("owner", "")),
                public_key=str(registration_payload.get("public_key", "")),
                communication_mode=str(
                    registration_payload.get("communication_mode", "remote")
                ),
                features=registration_payload.get("features"),
                requirements=registration_payload.get("requirements"),
                ai_context=registration_payload.get("ai_context"),
                metadata=registration_payload.get("metadata"),
                agent_key=agent_key,
                sbom=validation_payload.get("sbom"),
                container_image=validation_payload.get(
                    "container_image", CONTAINER_IMAGE_PRIMARY
                ),
                is_containerized=bool(
                    validation_payload.get("is_containerized", True)
                ),
                attestation=validation_payload.get("attestation"),
            )

            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=True)
            self._local_metrics.registration_status = "registered"
            return {"status": "success", "agent_id": agent_id}

        except _LibraryRegistrationError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=False)
            self._local_metrics.registration_status = "failed"
            message = str(exc).lower()
            if "already registered" in message and self._access_token:
                self._local_metrics.registration_status = "registered"
                return {
                    "status": "already_registered",
                    "agent_id": agent_id,
                    "message": "Agent already registered and alive",
                }
            if "validation failed" in message or "tpr phase 2" in message:
                raise TPRValidationFailed(str(exc)) from exc
            raise ARCPRequestError(str(exc)) from exc

        except _LibraryARCPError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=False)
            self._local_metrics.registration_status = "failed"
            raise ARCPRequestError(str(exc)) from exc

        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=False)
            self._local_metrics.registration_status = "failed"
            raise ARCPRequestError(str(exc)) from exc

    # -- overrides with local metrics tracking ------------------------------

    async def request_attestation_challenge(
        self, agent_id: str, attestation_types: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        start = time.perf_counter()
        try:
            result = await super().request_attestation_challenge(
                agent_id, attestation_types=attestation_types
            )
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=True)
            if result is None:
                raise ARCPRequestError("Attestation not enabled on server")
            return result
        except (_LibraryARCPError, _LibrarySearchError) as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=False)
            raise ARCPRequestError(str(exc)) from exc
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=False)
            raise ARCPRequestError(str(exc)) from exc

    async def update_heartbeat(self, agent_id: str) -> None:
        if not self._access_token:
            raise ARCPRequestError("No ARCP access token available for heartbeat")
        start = time.perf_counter()
        try:
            await super().update_heartbeat(agent_id)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=True)
            self._local_metrics.last_heartbeat = datetime.utcnow()
        except _LibraryARCPError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=False)
            raise ARCPRequestError(str(exc)) from exc
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=False)
            raise ARCPRequestError(str(exc)) from exc

    async def update_metrics(
        self, agent_id: str, metrics_payload: Dict[str, Any]
    ) -> None:
        if not self._access_token:
            raise ARCPRequestError("No ARCP access token available for metrics")
        start = time.perf_counter()
        try:
            await super().update_metrics(agent_id, metrics_payload)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=True)
        except _LibraryARCPError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=False)
            raise ARCPRequestError(str(exc)) from exc
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=False)
            raise ARCPRequestError(str(exc)) from exc

    async def search_agents(
        self, query: str, max_results: int = 10
    ) -> List[Dict[str, Any]]:
        if not query.strip():
            return []
        start = time.perf_counter()
        try:
            results = await super().search_agents(
                query=query,
                top_k=max(1, int(max_results)),
                min_similarity=0.0,
            )
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=True)
            return [r.dict() if hasattr(r, "dict") else dict(r) for r in results]
        except _LibrarySearchError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=False)
            logger.debug("Search failed, returning empty: %s", exc)
            return []
        except _LibraryARCPError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=False)
            logger.debug("Search failed, returning empty: %s", exc)
            return []
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_local(elapsed_ms, success=False)
            logger.debug("Search failed, returning empty: %s", exc)
            return []

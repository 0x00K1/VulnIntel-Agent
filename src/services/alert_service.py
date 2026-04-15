"""Alert delivery service for VulnIntel."""

import asyncio
import hashlib
import logging
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

import httpx

from ..core.config import (
    AGENT_ID,
    ALERT_RATE_LIMIT_PER_HOUR,
    REQUEST_TIMEOUT,
    DESKTOP_PATH_ALERTS,
    DESKTOP_PATH_USER_STATUS,
)

logger = logging.getLogger(__name__)


class AlertService:
    """Send CVE alerts to user endpoints with relevance-aware payloads."""

    def __init__(self, database=None, user_manager=None):
        self.session: Optional[httpx.AsyncClient] = None
        self.rate_limits: Dict[str, List[datetime]] = defaultdict(list)
        self.alert_queue: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        self.processing_tasks: Dict[str, asyncio.Task] = {}

        # Cache user online checks for 5 minutes.
        self.user_alive_cache: Dict[str, bool] = {}
        self.user_check_timestamps: Dict[str, datetime] = {}
        self.ALIVE_CHECK_DURATION = 300

        self.REQUEST_TIMEOUT = REQUEST_TIMEOUT
        self.db = database
        self.user_manager = user_manager

    async def send_alert(self, alert, user_preferences: Dict) -> bool:
        """Queue one alert for delivery if the user is not rate-limited."""
        try:
            # --- Apply user preference filters before queuing ---

            # Respect the user's severity threshold stored in preferences.
            # If the alert's severity is below the user's configured threshold,
            # skip it silently so only relevant alerts are delivered.
            severity_rank = {"unknown": 0, "none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
            alert_severity = (
                alert.severity.value if hasattr(alert.severity, "value") else str(alert.severity)
            ).lower()
            pref_threshold = str(user_preferences.get("severity_threshold", "low")).lower()
            if severity_rank.get(alert_severity, 0) < severity_rank.get(pref_threshold, 0):
                logger.info(
                    "Skipping alert %s for user %s: severity '%s' is below user threshold '%s'",
                    alert.alert_id,
                    alert.user_id,
                    alert_severity,
                    pref_threshold,
                )
                return False

            if self._is_rate_limited(alert.user_id):
                logger.warning("Rate limited alerts for user %s", alert.user_id)
                return False

            alert_payload = {
                "user_id": alert.user_id,
                "user_endpoint": alert.user_endpoint,
                "alert_id": alert.alert_id,
                "alert_type": "CVE Alert",
                "cve_id": alert.cve_id,
                # 'subject' is the standard dedup discriminator field.
                # VulnIntel populates it from cve_id (see DESKTOP_HTTP_CONTRACT.md).
                "subject": alert.cve_id,
                "category": alert.category.value if hasattr(alert.category, "value") else str(alert.category),
                "severity": alert.severity.value if hasattr(alert.severity, "value") else str(alert.severity),
                "priority": alert.priority.value if hasattr(alert.priority, "value") else str(alert.priority),
                "title": alert.title,
                "description": alert.description,
                "summary": alert.summary,
                "details": {
                    "cve_id": alert.cve_id,
                    "cvss_score": (
                        round(max(0.0, min(10.0, float(alert.cvss_score))), 1)
                        if alert.cvss_score is not None
                        else round(max(0.0, min(10.0, float(alert.risk_score))), 1)
                    ),
                    "affected_assets": alert.affected_assets,
                    "business_impact": alert.business_impact,
                    "technical_impact": alert.technical_impact,
                    "risk_score": alert.risk_score,
                    "immediate_actions": alert.immediate_actions,
                    "remediation_steps": alert.remediation_steps,
                },
                "timestamp": alert.created_at.isoformat(),
                "expires_at": alert.expiry_date.isoformat() if alert.expiry_date else None,
                "source": "VulnIntel Agent",
                "agent_id": AGENT_ID,
            }

            await self.queue_alert(alert.user_id, alert_payload)
            self._update_rate_limit(alert.user_id)
            return True
        except Exception as exc:
            logger.error("Error queueing alert for user %s: %s", alert.user_id, exc)
            return False

    def _is_rate_limited(self, user_id: str) -> bool:
        """Use a rolling 1-hour window for per-user rate limiting."""
        now = datetime.now()
        one_hour_ago = now - timedelta(hours=1)
        recent = [ts for ts in self.rate_limits.get(user_id, []) if ts > one_hour_ago]
        self.rate_limits[user_id] = recent
        return len(recent) >= ALERT_RATE_LIMIT_PER_HOUR

    def _update_rate_limit(self, user_id: str) -> None:
        self.rate_limits[user_id].append(datetime.now())

    def _generate_dedup_key(
        self,
        alert_payload: Dict[str, Any],
        target_identity: Optional[str] = None,
    ) -> str:
        """
        Deterministic dedup key — see agents/DESKTOP_HTTP_CONTRACT.md.

        Standard positions (same for every agent):
          source_agent | alert_type | severity | subject | user_identity

        'subject' is the agent-specific discriminator already set in the
        payload by the caller. For VulnIntel this is the cve_id.
        """
        try:
            source_agent = (
                alert_payload.get("source_agent")
                or alert_payload.get("agent_id")
                or "unknown"
            )
            alert_type   = alert_payload.get("alert_type", "generic")
            severity     = alert_payload.get("severity", "unknown")
            subject      = alert_payload.get("subject", "unknown")
            identity = (
                target_identity
                or alert_payload.get("user_endpoint")
                or alert_payload.get("user_id")
                or "unknown"
            )

            raw = f"{source_agent}|{alert_type}|{severity}|{subject}|{identity}"
            return hashlib.sha256(raw.encode("utf-8")).hexdigest()
        except Exception as exc:
            logger.warning("Failed to generate dedup key: %s", exc)
            fallback = f"{alert_payload.get('subject', 'unknown')}_{alert_payload.get('user_id', 'unknown')}"
            return fallback

    async def _get_auth_key(self, user_id: str) -> Optional[str]:
        try:
            if self.user_manager:
                return await self.user_manager.get_auth_key(user_id)
            return None
        except Exception as exc:
            logger.error("Failed to get auth key for user %s: %s", user_id, exc)
            return None

    async def _send_alert_to_user(self, user_id: str, alert_payload: Dict[str, Any]) -> bool:
        """Send one alert payload to the user endpoint."""
        if not self.user_manager:
            logger.error("UserManager not available for alert delivery")
            return False

        user_endpoint = await self.user_manager.get_user_endpoint(user_id)
        user_endpoint = str(user_endpoint or "").strip()
        if not user_endpoint:
            logger.warning(
                "Skipping alert delivery for user %s: no active endpoint registration",
                user_id,
            )
            return False

        auth_key = await self._get_auth_key(user_id)
        if not auth_key:
            logger.error("No auth key found for user %s", user_id)
            return False

        dedup_key = self._generate_dedup_key(alert_payload, target_identity=user_endpoint)
        secure_payload = dict(alert_payload)
        secure_payload.update(
            {
                "user_id": user_id,
                "user_endpoint": user_endpoint,
                "auth_key": auth_key,
                "dedup_key": dedup_key,
                "source_agent": AGENT_ID,
                "timestamp": datetime.now().isoformat(),
            }
        )

        endpoint = f"{user_endpoint}{DESKTOP_PATH_ALERTS}"
        if self.session is None:
            self.session = httpx.AsyncClient(timeout=httpx.Timeout(self.REQUEST_TIMEOUT))

        try:
            response = await self.session.post(
                endpoint,
                json=secure_payload,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "VulnIntel-Agent/2.0.0",
                    "X-Agent-ID": AGENT_ID,
                },
            )
        except httpx.TimeoutException:
            logger.warning("Timeout sending alert to %s", endpoint)
            return False
        except Exception as exc:
            logger.warning("Error sending alert to %s: %s", endpoint, exc)
            return False

        if response.status_code not in {200, 202}:
            logger.warning("Alert send failed to %s: HTTP %s", endpoint, response.status_code)
            return False

        if self.db:
            cve_id = (
                alert_payload.get("cve_id")
                or (alert_payload.get("details") or {}).get("cve_id")
                or ""
            )
            if cve_id:
                try:
                    if not await self.db.has_alert_for_cve(user_id, cve_id):
                        await self.db.store_alert_history(user_id, alert_payload)
                except Exception as hist_err:
                    logger.warning("Could not store alert history for %s: %s", user_id, hist_err)
        return True

    async def queue_alert(self, user_id: str, alert_payload: Dict[str, Any]) -> None:
        """Queue alert for one user and trigger async processing."""
        if user_id in self.user_alive_cache and not self.user_alive_cache[user_id]:
            last_check = self.user_check_timestamps.get(user_id)
            if last_check and (datetime.now() - last_check).total_seconds() < self.ALIVE_CHECK_DURATION:
                logger.info("Skipping alert queue for user %s (recently confirmed offline)", user_id)
                return

        self.alert_queue[user_id].append(
            {
                "user_id": user_id,
                "alert": alert_payload,
                "timestamp": datetime.utcnow(),
            }
        )

        if user_id not in self.processing_tasks:
            self.processing_tasks[user_id] = asyncio.create_task(
                self._process_alert_queue_for_user_internal(user_id)
            )

    async def _process_alert_queue_for_user_internal(self, user_id: str) -> None:
        """Process all queued alerts for one user in a single alive-checked batch."""
        try:
            user_alive = await self._check_user_alive(user_id)
            if not user_alive:
                self.alert_queue[user_id].clear()
                return

            batch = list(self.alert_queue[user_id])
            self.alert_queue[user_id].clear()
            if batch:
                await self._process_alert_batch(batch)
        finally:
            self.processing_tasks.pop(user_id, None)

    async def _process_alert_batch(self, batch: List[Dict[str, Any]]) -> None:
        tasks: List[asyncio.Task] = []
        for item in batch:
            user_id = item.get("user_id")
            alert_payload = item.get("alert")
            if user_id and isinstance(alert_payload, dict):
                tasks.append(asyncio.create_task(self._send_alert_to_user(user_id, alert_payload)))

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def cleanup(self) -> None:
        """Close pending resources and cancel queue workers."""
        for task in list(self.processing_tasks.values()):
            if not task.done():
                task.cancel()
        if self.processing_tasks:
            await asyncio.gather(*self.processing_tasks.values(), return_exceptions=True)
        self.processing_tasks.clear()

        if self.session:
            await self.session.aclose()
            self.session = None

    async def _check_user_alive(self, user_id: str) -> bool:
        """Check and cache whether a user endpoint is currently reachable."""
        try:
            current_time = datetime.now()
            cached_status = self.user_alive_cache.get(user_id)
            cached_at = self.user_check_timestamps.get(user_id)
            if (
                cached_at
                and cached_status is not None
                and (current_time - cached_at).total_seconds() < self.ALIVE_CHECK_DURATION
            ):
                return cached_status

            if not self.user_manager:
                self._cache_user_alive_status(user_id, False)
                return False

            user_endpoint = await self.user_manager.get_user_endpoint(user_id)
            auth_key = await self.user_manager.get_auth_key(user_id)
            if not user_endpoint or not auth_key:
                self._cache_user_alive_status(user_id, False)
                return False

            alive_check_payload = {
                "user_id": user_id,
                "user_endpoint": user_endpoint,
                "auth_key": auth_key,
                "agent_id": AGENT_ID,
                "timestamp": current_time.isoformat(),
                "check_type": "alive_status",
            }

            if self.session is None:
                self.session = httpx.AsyncClient(timeout=httpx.Timeout(self.REQUEST_TIMEOUT))

            response = await self.session.post(
                f"{user_endpoint}{DESKTOP_PATH_USER_STATUS}",
                json=alive_check_payload,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "VulnIntel-Agent/2.0.0",
                    "X-Agent-ID": AGENT_ID,
                },
            )
            is_alive = bool(response.status_code == 200 and response.json().get("user_alive", False))
            self._cache_user_alive_status(user_id, is_alive)
            return is_alive
        except Exception as exc:
            logger.warning("Alive check failed for user %s: %s", user_id, exc)
            self._cache_user_alive_status(user_id, False)
            return False

    def _cache_user_alive_status(self, user_id: str, is_alive: bool) -> None:
        self.user_alive_cache[user_id] = is_alive
        self.user_check_timestamps[user_id] = datetime.now()

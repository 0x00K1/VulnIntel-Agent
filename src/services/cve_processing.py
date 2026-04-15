"""CVE processing pipeline — ingest, correlate, and dispatch alerts."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from ..core.config import AGENT_ID
from ..core.helpers import _now_iso
from ..models.alerts import Alert, AlertCategory, AlertPriority, AlertSeverity
from ..models.vulnerability import CVEData, CVSSMetrics, SeverityLevel
from ..core.state import (
    alert_service,
    analytics_manager,
    arcp_client,
    asset_analyzer,
    cve_processing_duration,
    db,
    user_manager,
    vulnerabilities_discovered,
)
from .alert_generation import calculate_risk_score, generate_alert

logger = logging.getLogger(__name__)


async def process_cve(cve_data: Dict[str, Any]) -> None:
    """CVE processing with AI insights."""
    try:
        # Normalize affected_products format
        affected_products = cve_data.get("affected_products", [])
        if affected_products and isinstance(affected_products[0], str):
            affected_products = [{"product": product} for product in affected_products]

        # Normalize severity
        severity = cve_data.get("severity", "unknown").lower()
        if severity not in ("unknown", "none", "low", "medium", "high", "critical"):
            severity = "unknown"

        def _fallback_cvss_for_severity(level: str) -> float:
            fallback_map = {
                "critical": 9.8,
                "high": 8.0,
                "medium": 5.5,
                "low": 3.1,
                "none": 0.0,
                "unknown": 0.0,
            }
            return fallback_map.get(level, 0.0)

        raw_cvss = cve_data.get("cvss_score")
        try:
            parsed_cvss = float(raw_cvss) if raw_cvss is not None else None
        except (TypeError, ValueError):
            parsed_cvss = None

        normalized_cvss = round(
            max(
                0.0,
                min(
                    10.0,
                    parsed_cvss
                    if parsed_cvss is not None
                    else _fallback_cvss_for_severity(severity),
                ),
            ),
            1,
        )

        cve = CVEData(
            cve_id=cve_data["cve_id"],
            description=cve_data["description"],
            published_date=datetime.fromisoformat(cve_data["published_date"]),
            severity=SeverityLevel(severity),
            cvss_metrics=CVSSMetrics(
                version=str(cve_data.get("cvss_version") or "normalized"),
                base_score=normalized_cvss,
            ),
            affected_products=affected_products,
            vendor_names=cve_data.get("vendor_names", []),
            product_names=cve_data.get("product_names", []),
            data_source=cve_data.get("data_source", "nvd"),
        )

        # Store CVE in database
        try:
            stored = await db.store_cve(cve_data)
            if stored:
                logger.info("✅ CVE %s stored in database", cve_data["cve_id"])
            else:
                logger.warning("⚠️ Failed to store CVE %s in database", cve_data["cve_id"])
        except Exception as store_error:
            logger.error("❌ Error storing CVE %s: %s", cve_data["cve_id"], store_error)

        # Record vulnerability discovery
        await analytics_manager.record_vulnerability_discovery(
            cve.cve_id, cve.severity.value, [], "system"
        )
        vulnerabilities_discovered.labels(severity=cve.severity.value).inc()

        # Find affected users and generate personalized alerts
        affected_users = await find_affected_users(cve)

        for affected_user in affected_users:
            user_id = affected_user.get("user_id", "")
            matched_assets = affected_user.get("matched_assets", [])
            if not user_id or not matched_assets:
                continue

            try:
                await db.track_cve_for_user(user_id, cve.cve_id)
            except Exception as track_error:
                logger.warning(
                    "⚠️ Failed to track CVE %s for user %s: %s",
                    cve.cve_id,
                    user_id,
                    track_error,
                )

            # Avoid duplicate alerts for the same CVE
            if await db.has_alert_for_cve(user_id, cve.cve_id):
                continue

            await generate_alert(
                cve=cve,
                user_id=user_id,
                matched_assets=matched_assets,
                match_reasons=affected_user.get("match_reasons", {}),
            )

    except Exception as e:
        logger.error("❌ CVE processing failed: %s", e)


async def find_affected_users(cve: CVEData) -> List[Dict[str, Any]]:
    """Find users affected by a CVE using strict asset relevance matching."""
    try:
        affected_users: List[Dict[str, Any]] = []

        users = user_manager.get_all_users()

        for user_data in users:
            user_id = user_data["user_id"]
            user_profile = user_manager.get_user_profile(user_id)
            if not user_profile:
                continue

            match = asset_analyzer.match_cve_to_assets(
                cve, user_profile.registration.assets
            )

            # Fallback: check custom keywords
            if not match["is_related"]:
                custom_keywords = [
                    kw.lower().strip()
                    for kw in (user_profile.registration.custom_keywords or [])
                    if isinstance(kw, str) and kw.strip()
                ]
                if custom_keywords:
                    cve_text = " ".join(
                        [
                            str(cve.description or ""),
                            str(cve.cve_id or ""),
                            " ".join(cve.product_names or []),
                            " ".join(cve.vendor_names or []),
                        ]
                    ).lower()
                    matched_keywords = [kw for kw in custom_keywords if kw in cve_text]
                    if matched_keywords:
                        match = {
                            "is_related": True,
                            "matched_assets": [f"keyword:{kw}" for kw in matched_keywords],
                            "match_reasons": {
                                f"keyword:{kw}": [f"CVE matches custom keyword '{kw}'"]
                                for kw in matched_keywords
                            },
                        }

            if match["is_related"] and match["matched_assets"]:
                affected_users.append(
                    {
                        "user_id": user_id,
                        "matched_assets": match["matched_assets"],
                        "match_reasons": match["match_reasons"],
                    }
                )

        return affected_users

    except Exception as e:
        logger.error("❌ Error finding affected users: %s", e)
        return []

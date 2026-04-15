"""Alert generation and risk scoring."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from ..core.config import AGENT_ID
from ..core.helpers import _now_iso
from ..models.alerts import Alert, AlertCategory, AlertPriority, AlertSeverity
from ..models.vulnerability import CVEData, SeverityLevel
from ..models.registration import UserProfile
from ..core.state import (
    active_users_gauge,
    alert_generation_duration,
    alert_service,
    alerts_sent_counter,
    analytics_manager,
    arcp_client,
    user_manager,
)

logger = logging.getLogger(__name__)


async def generate_alert(
    cve: CVEData,
    user_id: str,
    matched_assets: List[str],
    match_reasons: Optional[Dict[str, List[str]]] = None,
) -> None:
    """Generate alert with strict relevance context."""
    try:
        if not matched_assets:
            logger.info(
                "Skipping alert for user %s and CVE %s because no related assets were found",
                user_id,
                cve.cve_id,
            )
            return

        start_time = datetime.now()

        matched_assets_preview = ", ".join(matched_assets[:5])
        if len(matched_assets) > 5:
            matched_assets_preview += f" (+{len(matched_assets) - 5} more)"

        with alert_generation_duration.time():
            user_profile = user_manager.get_user_profile(user_id)
            if not user_profile:
                return

            user_endpoint = await user_manager.get_user_endpoint(user_id)

            cvss_score = (
                cve.cvss_metrics.base_score
                if cve.cvss_metrics and cve.cvss_metrics.base_score is not None
                else {
                    SeverityLevel.CRITICAL: 9.8,
                    SeverityLevel.HIGH: 8.0,
                    SeverityLevel.MEDIUM: 5.5,
                    SeverityLevel.LOW: 3.1,
                    SeverityLevel.NONE: 0.0,
                    SeverityLevel.UNKNOWN: 0.0,
                }.get(cve.severity, 0.0)
            )
            cvss_score = round(max(0.0, min(10.0, float(cvss_score))), 1)
            risk_score = calculate_risk_score(cve, user_profile)

            business_impact_by_severity = {
                SeverityLevel.CRITICAL: "High likelihood of business disruption and security incidents across monitored systems.",
                SeverityLevel.HIGH: "Elevated business risk requiring urgent mitigation planning and patch coordination.",
                SeverityLevel.MEDIUM: "Moderate business risk that should be triaged and remediated in standard patch windows.",
                SeverityLevel.LOW: "Limited immediate business impact, but remediation is recommended to reduce cumulative exposure.",
                SeverityLevel.NONE: "No direct business impact identified at this time.",
                SeverityLevel.UNKNOWN: "Business impact is currently uncertain and requires further validation.",
            }

            immediate_actions = [
                f"Validate exposure on impacted assets: {matched_assets_preview}",
                "Check vendor advisories and patch availability for this CVE",
                "Increase monitoring for exploitation indicators tied to this vulnerability",
            ]
            remediation_steps = [
                "Apply vendor patches or fixed versions as soon as operationally possible",
                "Implement temporary hardening/workarounds where patching is delayed",
                "Re-scan affected assets and verify remediation closure",
            ]

            alert = Alert(
                alert_id=f"alert_{uuid.uuid4().hex[:8]}",
                user_id=user_id,
                user_endpoint=user_endpoint,
                category=AlertCategory.NEW_VULNERABILITY,
                severity=AlertSeverity(cve.severity.value),
                priority=(
                    AlertPriority.URGENT
                    if cve.severity == SeverityLevel.CRITICAL or cvss_score >= 9.0
                    else AlertPriority.HIGH
                    if cve.severity == SeverityLevel.HIGH
                    else AlertPriority.MEDIUM
                ),
                title=f"{cve.cve_id} | {cve.severity.value.upper()} | CVSS {cvss_score:.1f}",
                description=cve.description,
                summary=(
                    f"{cve.cve_id} affects {len(matched_assets)} asset(s): {matched_assets_preview}. "
                    f"Risk score: {risk_score:.1f}/10, CVSS: {cvss_score:.1f}."
                ),
                cve_id=cve.cve_id,
                cvss_score=cvss_score,
                affected_assets=matched_assets,
                business_impact=business_impact_by_severity.get(
                    cve.severity, business_impact_by_severity[SeverityLevel.UNKNOWN]
                ),
                technical_impact=(
                    f"{cve.description} (CVSS {cvss_score:.1f}, severity {cve.severity.value})."
                ),
                risk_score=risk_score,
                context_data={
                    "match_reasons": match_reasons or {},
                    "matched_assets_count": len(matched_assets),
                    "cvss_score_source": "normalized",
                },
                immediate_actions=immediate_actions,
                remediation_steps=remediation_steps,
            )

            merged_preferences: Dict[str, Any] = {
                "severity_threshold": user_profile.registration.severity_threshold or "medium",
            }

            success = await alert_service.send_alert(alert, merged_preferences)

            await analytics_manager.record_alert_sent(
                alert.alert_id, user_id, alert.severity.value, "api", success
            )
            alerts_sent_counter.labels(severity=alert.severity.value, channel="api").inc()

            try:
                active_users_gauge.inc()
            except Exception:
                pass

            await analytics_manager.record_user_activity(
                user_id,
                "alert_received",
                {
                    "alert_id": alert.alert_id,
                    "cve_id": cve.cve_id,
                    "matched_assets": matched_assets,
                },
            )

        generation_time = (datetime.now() - start_time).total_seconds()
        logger.info("🚨 Alert generated for user %s: %s", user_id, alert.alert_id)

        try:
            alert_metrics = {
                "operation": "alert_generation",
                "timestamp": datetime.now().isoformat(),
                "alert_id": alert.alert_id,
                "cve_id": cve.cve_id,
                "user_id": user_id,
                "severity": alert.severity.value,
                "matched_assets": matched_assets,
                "generation_time": generation_time,
                "success": True,
            }
            await arcp_client.update_metrics(AGENT_ID, alert_metrics)
        except Exception:
            pass

    except Exception as e:
        logger.error("❌ Alert generation failed: %s", e)
        try:
            error_metrics = {
                "operation": "alert_generation",
                "timestamp": datetime.now().isoformat(),
                "cve_id": cve.cve_id if cve else "unknown",
                "user_id": user_id,
                "success": False,
                "error": str(e),
            }
            await arcp_client.update_metrics(AGENT_ID, error_metrics)
        except Exception:
            pass


def calculate_risk_score(cve: CVEData, user_profile: UserProfile) -> float:
    """Calculate risk score based on CVE and user context."""
    base_score = 5.0

    severity_multipliers = {
        SeverityLevel.UNKNOWN: 0.2,
        SeverityLevel.NONE: 0.1,
        SeverityLevel.LOW: 0.3,
        SeverityLevel.MEDIUM: 0.6,
        SeverityLevel.HIGH: 0.8,
        SeverityLevel.CRITICAL: 1.0,
    }

    risk_score = base_score * severity_multipliers.get(cve.severity, 0.5)

    risk_tolerance = (user_profile.registration.risk_tolerance or "medium").lower()
    risk_tolerance_multipliers = {"low": 1.3, "medium": 1.0, "high": 0.7}
    risk_score *= risk_tolerance_multipliers.get(risk_tolerance, 1.0)

    return min(risk_score, 10.0)

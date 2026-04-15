"""Ownership and disconnect safety tests for alert delivery."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from src.services.alert_service import AlertService
from src.core.config import DESKTOP_PATH_ALERTS


@pytest.mark.asyncio
async def test_send_alert_skips_when_user_has_no_active_endpoint() -> None:
    """A disconnected user must not receive alerts, even if payload carries a stale endpoint."""

    user_manager = SimpleNamespace(
        get_user_endpoint=AsyncMock(return_value=None),
        get_auth_key=AsyncMock(return_value="stale-auth-key"),
    )
    service = AlertService(user_manager=user_manager)
    service.session = AsyncMock()

    sent = await service._send_alert_to_user(
        "user-123",
        {
            "user_id": "user-123",
            "user_endpoint": "http://stale-client:8080",
            "alert_id": "alert-1",
            "cve_id": "CVE-2026-0001",
            "details": {"cve_id": "CVE-2026-0001"},
        },
    )

    assert sent is False
    service.session.post.assert_not_called()


@pytest.mark.asyncio
async def test_send_alert_uses_current_registered_endpoint() -> None:
    """Delivery must target the currently registered endpoint, not stale queued payload data."""

    user_manager = SimpleNamespace(
        get_user_endpoint=AsyncMock(return_value="http://current-client:8080"),
        get_auth_key=AsyncMock(return_value="auth-key-123"),
    )
    service = AlertService(user_manager=user_manager)
    service.session = AsyncMock()
    service.session.post = AsyncMock(return_value=SimpleNamespace(status_code=200))

    sent = await service._send_alert_to_user(
        "user-abc",
        {
            "user_id": "user-abc",
            "user_endpoint": "http://stale-client:8080",
            "alert_id": "alert-2",
            "cve_id": "CVE-2026-9999",
            "details": {"cve_id": "CVE-2026-9999"},
        },
    )

    assert sent is True
    args, kwargs = service.session.post.call_args
    assert args[0] == f"http://current-client:8080{DESKTOP_PATH_ALERTS}"
    assert kwargs["json"]["user_endpoint"] == "http://current-client:8080"
    assert kwargs["json"]["user_id"] == "user-abc"


@pytest.mark.asyncio
async def test_send_alert_payload_excludes_compliance_and_normalizes_cvss() -> None:
    user_manager = SimpleNamespace()
    service = AlertService(user_manager=user_manager)

    captured: dict = {}

    async def fake_queue_alert(_user_id: str, payload: dict) -> None:
        captured["payload"] = payload

    service.queue_alert = fake_queue_alert  # type: ignore[assignment]

    alert = SimpleNamespace(
        user_id="user-900",
        user_endpoint="http://desktop:8080",
        alert_id="alert-900",
        cve_id="CVE-2026-9000",
        category=SimpleNamespace(value="new_vulnerability"),
        severity=SimpleNamespace(value="medium"),
        priority=SimpleNamespace(value="medium"),
        title="CVE-2026-9000 | MEDIUM | CVSS 5.5",
        description="Example description",
        summary="Example summary",
        cvss_score=None,
        affected_assets=["Windows"],
        business_impact="Moderate business risk",
        technical_impact="Moderate technical impact",
        risk_score=5.5,
        immediate_actions=["Investigate affected systems"],
        remediation_steps=["Apply vendor patch"],
        compliance_implications=["Should not be sent"],
        created_at=datetime.now(timezone.utc),
        expiry_date=None,
    )

    queued = await service.send_alert(alert, {"severity_threshold": "low"})

    assert queued is True
    payload = captured["payload"]
    assert payload["details"]["cvss_score"] == 5.5
    assert "compliance_implications" not in payload["details"]

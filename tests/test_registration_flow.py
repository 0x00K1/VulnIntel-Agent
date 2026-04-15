"""Registration and heartbeat flow tests for VulnIntel ARCP integration."""

from __future__ import annotations

import asyncio
import json
from datetime import date, datetime

import pytest

from src.app import main as vulnintel_main
from src.core.arcp_client import ARCPRequestError, TPRValidationFailed


def _reset_registration_state() -> None:
    vulnintel_main.registration_state["registered"] = False
    vulnintel_main.registration_state["last_registration_error"] = None
    vulnintel_main.registration_state["access_token_present"] = False
    vulnintel_main.registration_state["last_registration_at"] = None


def _contains_datetime_like(value: object) -> bool:
    if isinstance(value, (datetime, date)):
        return True
    if isinstance(value, dict):
        return any(_contains_datetime_like(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_contains_datetime_like(v) for v in value)
    return False


@pytest.mark.asyncio
async def test_register_with_arcp_success(monkeypatch: pytest.MonkeyPatch) -> None:
    _reset_registration_state()
    vulnintel_main.arcp_client._access_token = None

    async def fake_challenge(agent_id: str) -> dict:
        assert agent_id == vulnintel_main.AGENT_ID
        return {"challenge_id": "challenge-1", "nonce": "nonce-1"}

    async def fake_register_with_tpr(
        *, registration_payload: dict, validation_payload: dict, **_
    ) -> dict:
        assert registration_payload["agent_id"] == vulnintel_main.AGENT_ID
        assert _contains_datetime_like(registration_payload) is False
        json.dumps(registration_payload)
        assert validation_payload["agent_id"] == vulnintel_main.AGENT_ID
        assert isinstance(validation_payload.get("sbom"), str)
        assert validation_payload.get("container_image")
        assert validation_payload.get("attestation", {}).get("challenge_id") == "challenge-1"
        vulnintel_main.arcp_client._access_token = "ops-token"
        return {"status": "success"}

    monkeypatch.setattr(
        vulnintel_main.arcp_client,
        "request_attestation_challenge",
        fake_challenge,
    )
    monkeypatch.setattr(
        vulnintel_main.arcp_client,
        "register_with_tpr",
        fake_register_with_tpr,
    )

    ok = await vulnintel_main.register_with_arcp()
    assert ok is True
    assert vulnintel_main.registration_state["registered"] is True
    assert vulnintel_main.registration_state["last_registration_error"] is None
    assert vulnintel_main.registration_state["access_token_present"] is True
    assert vulnintel_main.registration_state["last_registration_at"] is not None


@pytest.mark.asyncio
async def test_register_with_arcp_validation_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    _reset_registration_state()
    vulnintel_main.arcp_client._access_token = None

    async def fake_challenge(_: str) -> dict:
        return {"challenge_id": "challenge-2", "nonce": "nonce-2"}

    async def fake_register_with_tpr(**_) -> dict:
        raise TPRValidationFailed("endpoint validation failed")

    monkeypatch.setattr(
        vulnintel_main.arcp_client,
        "request_attestation_challenge",
        fake_challenge,
    )
    monkeypatch.setattr(
        vulnintel_main.arcp_client,
        "register_with_tpr",
        fake_register_with_tpr,
    )

    ok = await vulnintel_main.register_with_arcp()
    assert ok is False
    assert vulnintel_main.registration_state["registered"] is False
    assert "endpoint validation failed" in str(
        vulnintel_main.registration_state["last_registration_error"]
    )


@pytest.mark.asyncio
async def test_heartbeat_failure_moves_registration_to_degraded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vulnintel_main.registration_state["registered"] = True
    vulnintel_main.registration_state["last_registration_error"] = None
    vulnintel_main.arcp_client._access_token = "ops-token"

    async def fake_update_heartbeat(_: str) -> None:
        raise ARCPRequestError("heartbeat update failed")

    async def fake_update_metrics(_: str, __: dict) -> None:
        return None

    async def cancel_sleep(_: float) -> None:
        raise asyncio.CancelledError()

    monkeypatch.setattr(
        vulnintel_main.arcp_client,
        "update_heartbeat",
        fake_update_heartbeat,
    )
    monkeypatch.setattr(
        vulnintel_main.arcp_client,
        "update_metrics",
        fake_update_metrics,
    )
    monkeypatch.setattr(vulnintel_main.asyncio, "sleep", cancel_sleep)

    with pytest.raises(asyncio.CancelledError):
        await vulnintel_main.heartbeat_task()

    assert vulnintel_main.registration_state["registered"] is True
    assert "heartbeat update failed" in str(
        vulnintel_main.registration_state["last_registration_error"]
    )


@pytest.mark.asyncio
async def test_heartbeat_auth_failure_marks_unregistered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vulnintel_main.registration_state["registered"] = True
    vulnintel_main.registration_state["last_registration_error"] = None
    vulnintel_main.arcp_client._access_token = "ops-token"

    async def fake_update_heartbeat(_: str) -> None:
        raise ARCPRequestError("ARCP request failed (401) for /agents/x/heartbeat: Invalid token")

    async def fake_update_metrics(_: str, __: dict) -> None:
        return None

    async def cancel_sleep(_: float) -> None:
        raise asyncio.CancelledError()

    monkeypatch.setattr(
        vulnintel_main.arcp_client,
        "update_heartbeat",
        fake_update_heartbeat,
    )
    monkeypatch.setattr(
        vulnintel_main.arcp_client,
        "update_metrics",
        fake_update_metrics,
    )
    monkeypatch.setattr(vulnintel_main.asyncio, "sleep", cancel_sleep)

    with pytest.raises(asyncio.CancelledError):
        await vulnintel_main.heartbeat_task()

    assert vulnintel_main.registration_state["registered"] is False
    assert "(401)" in str(vulnintel_main.registration_state["last_registration_error"])


@pytest.mark.asyncio
async def test_heartbeat_attempts_reregistration_when_unregistered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _reset_registration_state()
    vulnintel_main.arcp_client._access_token = None
    calls = {"count": 0}

    async def fake_register_with_arcp() -> bool:
        calls["count"] += 1
        return False

    async def cancel_sleep(_: float) -> None:
        raise asyncio.CancelledError()

    monkeypatch.setattr(vulnintel_main, "register_with_arcp", fake_register_with_arcp)
    monkeypatch.setattr("src.background.tasks.register_with_arcp", fake_register_with_arcp)
    monkeypatch.setattr(vulnintel_main.asyncio, "sleep", cancel_sleep)

    with pytest.raises(asyncio.CancelledError):
        await vulnintel_main.heartbeat_task()

    assert calls["count"] >= 1
    assert vulnintel_main.registration_state["registered"] is False

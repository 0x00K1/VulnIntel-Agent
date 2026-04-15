"""Unit tests for CVE fetcher health reporting."""

from __future__ import annotations

import pytest

from src.services.cve_fetcher import CVEFetcher


@pytest.mark.asyncio
async def test_validate_api_connections_returns_structured_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fetcher = CVEFetcher()

    async def fake_nvd() -> bool:
        return True

    async def fake_mitre() -> bool:
        return False

    monkeypatch.setattr(fetcher, "check_nvd_connection", fake_nvd)
    monkeypatch.setattr(fetcher, "check_mitre_connection", fake_mitre)

    status = await fetcher.validate_api_connections()

    assert status["status"] == "degraded"
    assert status["nvd_reachable"] is True
    assert status["mitre_reachable"] is False
    assert "last_check" in status

"""Asset relevance and task operation tests for VulnIntel."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Iterator

import pytest
from fastapi.testclient import TestClient

from src.app import main as vulnintel_main
from src.services.asset_analyzer import AssetAnalyzer


@asynccontextmanager
async def _noop_lifespan(_app):
    yield


@pytest.fixture
def client() -> Iterator[TestClient]:
    original_lifespan = vulnintel_main.app.router.lifespan_context
    vulnintel_main.app.router.lifespan_context = _noop_lifespan
    vulnintel_main.task_store.clear()
    vulnintel_main.pending_responses.clear()

    try:
        with TestClient(vulnintel_main.app) as test_client:
            yield test_client
    finally:
        vulnintel_main.app.router.lifespan_context = original_lifespan


class _DummyRegistration:
    def __init__(self, assets):
        self.assets = assets
        self.custom_keywords = []
        self.risk_tolerance = "medium"
        self.severity_threshold = "low"


class _DummyUserProfile:
    def __init__(self, assets):
        self.registration = _DummyRegistration(assets)


def test_asset_matching_ignores_empty_assets() -> None:
    analyzer = AssetAnalyzer()
    cve = {
        "cve_id": "CVE-2026-0001",
        "description": "OpenSSL vulnerability in TLS handling",
        "affected_products": [{"vendor": "openssl", "product": "openssl"}],
    }

    match = analyzer.match_cve_to_assets(cve, [{"id": ""}, {"name": "   "}, ""])
    assert match["is_related"] is False
    assert match["matched_assets"] == []


def test_asset_matching_supports_id_only_assets() -> None:
    analyzer = AssetAnalyzer()
    cve = {
        "cve_id": "CVE-2026-1000",
        "description": "Apache HTTP Server path traversal issue",
        "affected_products": [{"vendor": "apache", "product": "http server"}],
    }

    match = analyzer.match_cve_to_assets(cve, [{"name": "apache"}])
    assert match["is_related"] is True
    assert "apache" in match["matched_assets"]


def test_asset_matching_strict_unrelated_assets() -> None:
    analyzer = AssetAnalyzer()
    cve = {
        "cve_id": "CVE-2026-2000",
        "description": "MySQL authentication bypass",
        "affected_products": [{"vendor": "oracle", "product": "mysql"}],
    }

    match = analyzer.match_cve_to_assets(cve, [{"name": "Apache HTTP Server"}])
    assert match["is_related"] is False
    assert match["matched_assets"] == []


def test_asset_matching_handles_string_and_dict_affected_products() -> None:
    analyzer = AssetAnalyzer()
    cve = {
        "cve_id": "CVE-2026-3000",
        "description": "Nginx denial of service",
        "affected_products": [
            "nginx web server",
            {"vendor": "nginx", "product": "nginx"},
        ],
    }

    match = analyzer.match_cve_to_assets(cve, [{"id": "nginx"}])
    assert match["is_related"] is True
    assert "nginx" in match["matched_assets"]


def test_task_lookup_specific_cve_success(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_get_cve(cve_id: str):
        assert cve_id == "CVE-2024-3094"
        return {
            "cve_id": cve_id,
            "description": "xz backdoor",
            "severity": "critical",
            "cvss_score": 10.0,
            "affected_products": [{"vendor": "xz", "product": "xz"}],
            "published_date": "2024-03-29T00:00:00.000",
        }

    monkeypatch.setattr(vulnintel_main.db, "get_cve", fake_get_cve)

    response = client.post(
        "/task",
        json={
            "task_id": "task-lookup-001",
            "operation": "lookup_specific_cve",
            "parameters": {"cve_id": "CVE-2024-3094"},
            "async": False,
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["result"]["found"] is True
    assert data["result"]["cve"]["cve_id"] == "CVE-2024-3094"


def test_task_lookup_specific_cve_not_found(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fake_get_cve(_cve_id: str):
        return None

    async def fake_fetch_cve_by_id(_cve_id: str):
        return None

    monkeypatch.setattr(vulnintel_main.db, "get_cve", fake_get_cve)
    monkeypatch.setattr(vulnintel_main.cve_fetcher, "fetch_cve_by_id", fake_fetch_cve_by_id)

    response = client.post(
        "/task",
        json={
            "task_id": "task-lookup-404",
            "operation": "lookup_specific_cve",
            "parameters": {"cve_id": "CVE-2024-9999"},
            "async": False,
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["result"]["found"] is False
    assert data["result"]["cve_id"] == "CVE-2024-9999"


def test_task_analyze_user_assets_related_only(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        vulnintel_main.user_manager,
        "get_user_profile",
        lambda _user_id: _DummyUserProfile([{"name": "apache"}]),
    )

    async def fake_recent_cves(days: int):
        assert days == 30
        return [
            {
                "cve_id": "CVE-2026-1111",
                "description": "Apache issue",
                "severity": "high",
                "cvss_score": 8.2,
                "affected_products": [{"vendor": "apache", "product": "http server"}],
                "published_date": "2026-02-20T00:00:00.000",
            },
            {
                "cve_id": "CVE-2026-2222",
                "description": "MySQL issue",
                "severity": "high",
                "cvss_score": 8.0,
                "affected_products": [{"vendor": "oracle", "product": "mysql"}],
                "published_date": "2026-02-20T00:00:00.000",
            },
        ]

    monkeypatch.setattr(vulnintel_main.db, "get_recent_cves", fake_recent_cves)

    # user_id is a top-level payload field — never inside parameters
    response = client.post(
        "/task",
        json={
            "task_id": "task-list-001",
            "operation": "analyze_user_assets",
            "user_id": "user-123",
            "parameters": {},
            "async": False,
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["result"]["total_related_cves"] == 1
    assert data["result"]["related_cves"][0]["cve_id"] == "CVE-2026-1111"


@pytest.mark.asyncio
async def test_process_cve_passes_matched_assets_to_alert(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = {"tracked": []}

    monkeypatch.setattr(
        vulnintel_main.user_manager,
        "get_all_users",
        lambda: [{"user_id": "user-1"}],
    )
    monkeypatch.setattr(
        vulnintel_main.user_manager,
        "get_user_profile",
        lambda _user_id: _DummyUserProfile([{"name": "apache"}]),
    )

    async def fake_user_endpoint(_user_id: str):
        return "http://desktop:8080"

    async def fake_store_cve(_cve):
        return True

    async def fake_has_alert(_user_id: str, _cve_id: str):
        return False

    async def fake_track_cve_for_user(user_id: str, cve_id: str):
        captured["tracked"].append((user_id, cve_id))
        return True

    async def fake_send_alert(alert, _prefs):
        captured["alert"] = alert
        return True

    async def noop_async(*_args, **_kwargs):
        return None

    monkeypatch.setattr(vulnintel_main.user_manager, "get_user_endpoint", fake_user_endpoint)
    monkeypatch.setattr(vulnintel_main.db, "store_cve", fake_store_cve)
    monkeypatch.setattr(vulnintel_main.db, "has_alert_for_cve", fake_has_alert)
    monkeypatch.setattr(vulnintel_main.db, "track_cve_for_user", fake_track_cve_for_user)
    monkeypatch.setattr(vulnintel_main.alert_service, "send_alert", fake_send_alert)
    monkeypatch.setattr(vulnintel_main.analytics_manager, "record_vulnerability_discovery", noop_async)
    monkeypatch.setattr(vulnintel_main.analytics_manager, "record_alert_sent", noop_async)
    monkeypatch.setattr(vulnintel_main.analytics_manager, "record_user_activity", noop_async)
    monkeypatch.setattr(vulnintel_main.arcp_client, "update_metrics", noop_async)

    await vulnintel_main.process_cve(
        {
            "cve_id": "CVE-2026-9090",
            "description": "Apache HTTP Server request smuggling",
            "published_date": "2026-02-20T00:00:00.000",
            "severity": "high",
            "affected_products": ["apache http server"],
            "product_names": ["http server"],
            "vendor_names": ["apache"],
            "data_source": "test",
        }
    )

    alert = captured.get("alert")
    assert alert is not None
    assert alert.cvss_score is not None
    assert "CVSS" in alert.title
    assert alert.affected_assets
    assert "apache" in ",".join(alert.affected_assets).lower()
    assert captured["tracked"] == [("user-1", "CVE-2026-9090")]

"""Contract and behavior tests for VulnIntel HTTP endpoints."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Iterator

import pytest
from fastapi.testclient import TestClient

from src.app import main as vulnintel_main


@asynccontextmanager
async def _noop_lifespan(_app):
    """Disable startup/shutdown side effects for endpoint tests."""
    yield


@pytest.fixture
def client() -> Iterator[TestClient]:
    """Build a test client with lifespan side effects disabled."""
    original_lifespan = vulnintel_main.app.router.lifespan_context
    vulnintel_main.app.router.lifespan_context = _noop_lifespan
    vulnintel_main.task_store.clear()
    vulnintel_main.pending_responses.clear()

    try:
        with TestClient(vulnintel_main.app) as test_client:
            yield test_client
    finally:
        vulnintel_main.app.router.lifespan_context = original_lifespan


def test_root_health_and_detailed_health_contract(client: TestClient) -> None:
    async def fake_validate_api_connections() -> dict:
        return {
            "status": "healthy",
            "nvd_reachable": True,
            "mitre_reachable": True,
            "last_check": "2026-03-08T00:00:00Z",
        }

    vulnintel_main.cve_fetcher.validate_api_connections = fake_validate_api_connections
    vulnintel_main.service_health["components"].pop("cve_feeds", None)

    root = client.get("/")
    assert root.status_code == 200
    root_data = root.json()
    assert {
        "service",
        "version",
        "status",
        "agent_id",
        "capabilities",
        "features",
    } <= set(root_data.keys())

    health = client.get("/health")
    assert health.status_code == 200
    health_data = health.json()
    assert {"status", "agent_id", "timestamp"} <= set(health_data.keys())

    detailed = client.get("/health/detailed")
    assert detailed.status_code == 200
    detailed_data = detailed.json()
    assert {"status", "timestamp", "version", "agent_id", "components"} <= set(
        detailed_data.keys()
    )
    assert "external_services" in detailed_data
    assert detailed_data["external_services"]["cve_feeds"]["status"] == "healthy"


def test_connection_endpoints_accept_schema_probe_payloads(client: TestClient) -> None:
    schema_probe = {
        "field": {"type": "string", "description": "schema probe"}
    }

    request_resp = client.post("/connection/request", json=schema_probe)
    assert request_resp.status_code == 200
    request_data = request_resp.json()
    assert {"status", "message"} <= set(request_data.keys())

    configure_resp = client.post("/connection/configure", json=schema_probe)
    assert configure_resp.status_code == 200
    configure_data = configure_resp.json()
    assert {"status", "message", "user_id", "registration_id"} <= set(
        configure_data.keys()
    )

    notify_resp = client.post("/connection/notify", json=schema_probe)
    assert notify_resp.status_code == 200
    notify_data = notify_resp.json()
    assert {"status", "message"} <= set(notify_data.keys())

    disconnect_resp = client.post("/connection/disconnect", json=schema_probe)
    assert disconnect_resp.status_code == 200
    disconnect_data = disconnect_resp.json()
    assert "status" in disconnect_data

    status_resp = client.get("/connection/status/probe-user")
    assert status_resp.status_code == 200
    status_data = status_resp.json()
    assert {"status", "user_id"} <= set(status_data.keys())


def test_connection_status_includes_recent_alerts_and_tracked_cves(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fake_get_user_registration(_user_id: str) -> dict:
        return {
            "assets": [{"name": "apache"}],
            "registration_date": "2026-03-01 08:00:00",
            "last_alert_sent": "2026-03-07 20:00:00",
            "endpoint_last_updated": "2026-03-07 19:00:00",
            "requirements": {"severity_threshold": "high"},
        }

    async def fake_get_user_alerts(_user_id: str, limit: int = 10) -> list[dict]:
        assert limit == 10
        return [{"alert_id": "alert-1", "sent_at": "2026-03-07 20:00:00"}]

    async def fake_get_tracked_cves(_user_id: str) -> list[str]:
        return ["CVE-2026-9090", "CVE-2026-8080"]

    monkeypatch.setattr(
        vulnintel_main.user_manager,
        "get_user_registration",
        fake_get_user_registration,
    )
    monkeypatch.setattr(vulnintel_main.db, "get_user_alerts", fake_get_user_alerts)
    monkeypatch.setattr(vulnintel_main.db, "get_tracked_cves", fake_get_tracked_cves)

    response = client.get("/connection/status/user-123")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "connected"
    assert data["recent_alerts"] == [{"alert_id": "alert-1", "sent_at": "2026-03-07 20:00:00"}]
    assert data["tracked_cves"] == ["CVE-2026-9090", "CVE-2026-8080"]
    assert data["tracked_cve_count"] == 2


def test_disconnect_attempts_auth_key_cleanup(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = {"remove_auth_key": 0}

    async def fake_get_user_registration(_user_id: str) -> dict:
        return {"user_id": "user-123"}

    async def fake_remove_user_registration(_user_id: str) -> bool:
        return True

    async def fake_remove_auth_key(_user_id: str) -> bool:
        calls["remove_auth_key"] += 1
        return True

    monkeypatch.setattr(
        vulnintel_main.user_manager,
        "get_user_registration",
        fake_get_user_registration,
    )
    monkeypatch.setattr(
        vulnintel_main.user_manager,
        "remove_user_registration",
        fake_remove_user_registration,
    )
    monkeypatch.setattr(
        vulnintel_main.user_manager,
        "remove_auth_key",
        fake_remove_auth_key,
    )

    response = client.post("/connection/disconnect", json={"user_id": "user-123"})
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "disconnected"
    assert calls["remove_auth_key"] == 1


def test_task_endpoints_contract_for_sync_and_async(client: TestClient) -> None:
    tasks_info = client.get("/tasks/info")
    assert tasks_info.status_code == 200
    tasks_info_data = tasks_info.json()
    assert {"agent_id", "available_tasks"} <= set(tasks_info_data.keys())

    sync_resp = client.post(
        "/task",
        json={
            "task_id": "task-sync-001",
            "operation": "health_check",
            "parameters": {"check_type": "quick"},
            "async": False,
        },
    )
    assert sync_resp.status_code == 200
    sync_data = sync_resp.json()
    assert {"status", "task_id", "operation"} <= set(sync_data.keys())
    assert sync_data["status"] in {"success", "failed", "invalid"}

    async_resp = client.post(
        "/task",
        json={
            "task_id": "task-async-001",
            "operation": "health_check",
            "parameters": {"check_type": "quick"},
            "async": True,
        },
    )
    assert async_resp.status_code == 202
    async_data = async_resp.json()
    assert {"status", "task_id", "operation"} <= set(async_data.keys())
    assert async_data["status"] == "queued"
    assert "status_url" in async_data

    status_resp = client.get("/task/status/task-async-001")
    assert status_resp.status_code == 200
    status_data = status_resp.json()
    assert {"task_id", "status", "operation"} <= set(status_data.keys())
    assert status_data["status"] in {
        "queued",
        "processing",
        "completed",
        "failed",
        "cancelled",
    }


def test_search_agents_query_is_optional(client: TestClient) -> None:
    response = client.get("/search/agents")
    assert response.status_code == 200
    data = response.json()
    assert {"agents", "total_results", "query"} <= set(data.keys())
    assert data["query"] == ""

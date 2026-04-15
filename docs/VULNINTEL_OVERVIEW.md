# VulnIntel — Design & Integration Overview

> Audience: developers/reviewers who need the **actual implemented behavior** of VulnIntel.

---

## 1) What VulnIntel Is

VulnIntel is a FastAPI-based vulnerability intelligence agent that continuously ingests CVEs, correlates them against user assets, and dispatches personalized alerts to desktop endpoints.

Core responsibilities:

- ARCP registration + heartbeat/metrics updates.
- Periodic CVE fetch from NVD (with MITRE enrichment).
- Strict asset-to-CVE matching (plus optional keyword fallback).
- Per-user alert generation and delivery with rate limits and dedup keys.
- Operational analytics and Prometheus metrics.

---

## 2) High-Level Architecture

### Figure 1 — Components and Data Flow

![High Architecture Diagram](High-Arch.svg)

---

## 3) Runtime Lifecycle

### 3.1 Startup (FastAPI lifespan)

On startup, the service:

1. Initializes `AnalyticsManager`.
2. Initializes database schema via `Database.init_database()`.
3. Starts Prometheus HTTP server (`METRICS_PORT`, default `8003`).
4. Schedules ARCP registration (`register_with_arcp`).
5. Starts background loops:
   - `background_monitoring()`
   - `heartbeat_task()`
   - `analytics_collection_task()`
   - `health_monitoring_task()`
   - `retry_pending_responses()`

### 3.2 Shutdown

On shutdown, it closes:

- ARCP client
- analytics manager
- alert service session/workers
- CVE fetcher HTTP session
- database wrapper resources

---

## 4) Implemented API Surface

### 4.1 Service & Health

- `GET /`
- `GET /info`
- `GET /ping`
- `GET /health`
- `GET /health/detailed`
- `GET /metrics`

### 4.2 Discovery / ARCP Compatibility

- `GET /search/agents`
- `POST /agents/{agent_id}/heartbeat`
- `POST /agents/{agent_id}/metrics`
- `POST /agents/report-metrics/{agent_id}`

### 4.3 Analytics

- `GET /analytics/performance`
- `GET /analytics/users/{user_id}`
- `GET /analytics/trends`

### 4.4 Task API

- `GET /tasks/info`
- `POST /task`
- `GET /task/status/{task_id}`
- `POST /task/cancel`

### 4.5 Connection API

- `POST /connection/request`
- `POST /connection/configure`
- `GET /connection/status/{user_id}`
- `POST /connection/disconnect`
- `POST /connection/notify`

---

## 5) Task System (Contract-Compliant)

Supported operations (`SUPPORTED_TASK_OPERATIONS`):

- `health_check`
- `cve_sync`
- `analyze_user_assets`
- `lookup_specific_cve`

Task features:

- Sync and async execution (`async` flag in request).
- Input normalization and strict parameter validation.
- Priority validation (`low|normal|high|urgent`).
- Timeout handling.
- Async state tracking in `task_store` + status polling.
- Cancellation support via `/task/cancel`.

### Figure 2 — `/task` Execution Flow

![Task Exec-Flow](Task-Execution-Flow.svg)

---

## 6) CVE Ingestion + Correlation Pipeline

### 6.1 Fetching and Enrichment

`CVEFetcher` behavior:

- Pulls from NVD with paging (`resultsPerPage=2000` max).
- Uses UTC day windows in monitoring loop.
- Applies client-side rate limiting for fetch/enrichment requests.
- Uses explicit retry logic in helper request paths (`_make_request`), while the main paginated NVD fetch loop currently performs single-attempt page fetches.
- Enriches each NVD CVE with MITRE details when available.
- Falls back to NVD-only structure if MITRE request fails.
- Reuses DB-cached CVE records to avoid repeated enrichment calls.

### 6.2 Background Monitoring Loop

`background_monitoring()`:

- Runs every `CVE_FETCH_INTERVAL` seconds (default 900).
- At UTC day boundary, calls `cleanup_old_data(days_to_keep=0)`, which clears prior rows from `cves`, `alert_history`, and `cve_tracking`.
- Fetches latest CVEs from NVD/MITRE.
- For each CVE:
  - normalize severity/CVSS
  - store in DB
  - find affected users
  - avoid duplicate alert history entries
  - generate/send alerts

### 6.3 Matching Logic

`AssetAnalyzer` does strict relevance matching:

1. Normalize/clean user assets; skip generic or empty assets.
2. Build canonical alias mapping (e.g., `postgres`→`postgresql`, `k8s`→`kubernetes`).
3. Extract CVE evidence from description/vendors/products/affected products.
4. Match via:
   - canonical product overlap, or
   - vendor+product overlap, or
   - keyword overlap in description evidence.
5. If no structural match, optional fallback uses user `custom_keywords`.

---

## 7) Alert Pipeline

### 7.1 Alert Construction

For each relevant CVE/user pair:

- Builds `Alert` model with severity, priority, CVSS, risk score, matched assets, and actions.
- `risk_score` is derived from severity and adjusted by user `risk_tolerance`:
  - `low` tolerance: amplify
  - `medium`: neutral
  - `high`: dampen

### 7.2 Filtering, Queueing, Delivery

`AlertService.send_alert()`:

- Applies user `severity_threshold` filter before queueing.
- Applies per-user hourly rate limit (`ALERT_RATE_LIMIT_PER_HOUR`, default 10).
- Queues alerts per user and processes them in batches.
- Performs cached user-alive checks via desktop `/agent/user/status`.
- Sends alerts to desktop `/agent/alerts` with:
  - `auth_key`
  - deterministic `dedup_key`
  - `source_agent`/agent metadata

### 7.3 Alert Persistence

On successful send (HTTP 200/202), stores alert history in SQLite and prevents duplicate alerts for the same `(user_id, cve_id)` pair.

---

## 8) Connection & Registration Flow

### Figure 3 — End-to-End User Onboarding

![E2E-User-Onboadring](E2E-User-Onboarding.svg)

Flow details:

- `/connection/request` supports schema probes and normal requests.
- If requirements callback fails, response is stored in `pending_responses` and retried later by `retry_pending_responses()` when a DB-registered `user_endpoint` exists for that user.
- `/connection/configure` validates registration and stores user profile/settings.
- On success, generates a 256-bit auth key and starts background asset analysis (`analyze_user_assets(user_id)`).
- `/connection/disconnect` removes registration + auth key and clears pending state.

---

## 9) Persistence Model (SQLite)

Primary tables created/used:

- `cves`: normalized CVE records + serialized source data.
- `user_registrations`: user requirements/assets/endpoint metadata.
- `alert_history`: delivered alert payloads.
- `cve_tracking`: per-user CVEs marked active/checked.
- `auth_keys` (created by `UserManager`): per-user secret for desktop callbacks.

Utility capabilities include table counts and recent CVE reads.

---

## 10) ARCP Integration

ARCP integration is implemented through `core/arcp_client.py` with TPR + DPoP-aware flow:

- Build registration payload (`AgentRegistration`) and validation payload.
- Request attestation challenge.
- Submit TPR registration and poll until completion.
- Maintain heartbeat and metrics updates every loop cycle.
- On auth/token failures, clear token and trigger full re-registration with backoff.

---

## 11) Configuration Defaults (Implemented)

Important defaults from `config.py`:

- Service: `HOST=localhost`, `PORT=8010`
- Metrics: `METRICS_PORT=8003`
- DB: `DB_PATH=/data/vulnintel.db`
- ARCP: `ARCP_URL=http://localhost:8001`
- CVE polling: `CVE_FETCH_INTERVAL=900` seconds
- Alert limit: `ALERT_RATE_LIMIT_PER_HOUR=10`
- DB default CVE lookback (`get_recent_cves` default): `CVE_DAYS_LOOKBACK=7`
- Task default CVE lookback (`analyze_user_assets`): `lookback_days=30`
- HTTP/retry: `REQUEST_TIMEOUT=30`, `MAX_RETRIES=3`, `RETRY_DELAY=5`

Desktop callback path constants:

- `/agent/alerts`
- `/agent/user/status`
- `/agent/connection/response`
- `/agent/notifications`

---

## 12) Implementation Notes / Constraints

- Task execution state is in-memory (`task_store`), so async task state is not durable across restarts.
- `pending_responses` is in-memory retry state for requirement callbacks.
- `retry_pending_responses()` currently does not remove entries from `pending_responses` after successful delivery.
- `search/agents` is implemented as compatibility/discovery endpoint, not a full registry service.

---

## 13) Source Scope Used For Verification

- `src/app/main.py`
- `src/core/config.py`
- `src/core/database.py`
- `src/services/cve_fetcher.py`
- `src/services/asset_analyzer.py`
- `src/services/alert_service.py`
- `src/services/user_manager.py`
- `src/core/arcp_client.py`
- `src/core/analytics_manager.py`
- `src/models/registration.py`
- `src/models/alerts.py`

---

## 14) One-Line Summary

VulnIntel is a CVE-intelligence service where the agent continuously ingests and enriches vulnerabilities, matches them to user assets with strict relevance logic, and delivers risk-filtered alerts to desktop endpoints while maintaining ARCP heartbeat/metrics integration.

# VulnIntel Agent

VulnIntel is a real-time vulnerability intelligence agent, purpose-built for the **AegisMesh** platform and tightly integrated with the **ARCP (Agent Registry & Control Protocol)**. It acts as a proactive, contract-compliant agent that not only delivers prioritized vulnerability alerts, but also executes a range of security intelligence tasks to support asset protection and risk management across the platform.

**Key Features & Role in AegisMesh:**

- **ARCP Integration:** VulnIntel automatically registers with ARCP, maintains heartbeats, and reports operational metrics, ensuring it is always discoverable and manageable within the AegisMesh ecosystem.
- **Primary Work:** Continuously ingests and enriches CVEs from NVD & MITRE, matches vulnerabilities to user assets using strict relevance logic, and delivers risk-filtered alerts to desktop endpoints.
- **Task Execution:** Beyond alert delivery, VulnIntel exposes a robust task API, enabling it to perform on-demand operations such as health checks, CVE synchronization, asset analysis, and specific CVE lookups. This makes it a versatile agent capable of both automated and user-triggered actions.
- **AegisMesh Synergy:** Supports secure onboarding, user asset registration, and persistent state management, operating as a foundational service for security intelligence within the platform.

For a full breakdown of how it works, including API details and architecture, read [`docs/VULNINTEL_OVERVIEW.md`](docs/VULNINTEL_OVERVIEW.md).
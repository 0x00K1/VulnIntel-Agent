"""Registration models for VulnIntel Agent"""

from datetime import datetime
from typing import List, Optional, Dict, Any, Union
from pydantic import BaseModel, Field
from enum import Enum

class RequiredConfigField(BaseModel):
    """Represents a required configuration field for an agent"""
    name: str = Field(..., description="Field name/identifier")
    label: str = Field(..., description="Display label for the field")
    type: str = Field(..., description="Field type: text, select, multiselect, boolean, number, textarea, array")
    description: Optional[str] = Field(None, description="Field description/help text")
    default_value: Optional[Union[str, int, bool, List[str]]] = Field(None, description="Default value")
    options: Optional[List[str]] = Field(None, description="Options for select/multiselect types")
    validation: Optional[str] = Field(None, description="Regex pattern for validation")
    placeholder: Optional[str] = Field(None, description="Placeholder text")
    example: Optional[Any] = Field(None, description="Example value")

class OptionalConfigField(BaseModel):
    """Represents an optional configuration field for an agent"""
    name: str = Field(..., description="Field name/identifier")
    label: str = Field(..., description="Display label for the field")
    type: str = Field(..., description="Field type: text, select, multiselect, boolean, number, textarea, array")
    description: Optional[str] = Field(None, description="Field description/help text")
    default_value: Optional[Union[str, int, bool, List[str]]] = Field(None, description="Default value")
    options: Optional[List[str]] = Field(None, description="Options for select/multiselect types")
    validation: Optional[str] = Field(None, description="Regex pattern for validation")
    placeholder: Optional[str] = Field(None, description="Placeholder text")
    example: Optional[Any] = Field(None, description="Example value")
    category: Optional[str] = Field(None, description="Grouping category for UI organization")

class AgentRequirements(BaseModel):
    """Agent requirements with required/optional field distinction"""
    system_requirements: Optional[List[str]] = Field(default_factory=list, description="System requirements")
    permissions: Optional[List[str]] = Field(default_factory=list, description="Required permissions")
    dependencies: Optional[List[str]] = Field(default_factory=list, description="Software dependencies")
    minimum_system_version: Optional[str] = Field(None, description="Minimum system version")
    minimum_memory_mb: Optional[int] = Field(None, description="Minimum memory in MB")
    minimum_disk_space_mb: Optional[int] = Field(None, description="Minimum disk space in MB")
    requires_internet: bool = Field(default=True, description="Requires internet connection")
    network_ports: Optional[List[str]] = Field(default_factory=list, description="Required network ports")
    
    # Configuration fields
    required_fields: Optional[List[RequiredConfigField]] = Field(default_factory=list, description="Required configuration fields")
    optional_fields: Optional[List[OptionalConfigField]] = Field(default_factory=list, description="Optional configuration fields")
    user_configuration: Optional[Dict[str, Any]] = Field(default_factory=dict, description="User-provided configuration values")
    schema_version: str = Field(default="1.0", description="Configuration schema version")

class AgentCapability(str, Enum):
    """Agent capabilities"""
    CVE_MONITORING = "cve_monitoring"
    VULN_ASSESSMENT = "vulnerability_assessment"
    THREAT_INTELLIGENCE = "threat_intelligence"
    ASSET_ANALYSIS = "asset_analysis"
    ALERT_MANAGEMENT = "alert_management"
    COMPLIANCE_MONITORING = "compliance_monitoring"
    RISK_SCORING = "risk_scoring"
    TREND_ANALYSIS = "trend_analysis"

class AgentFeature(str, Enum):
    """Agent features"""
    REAL_TIME_MONITORING = "real_time_monitoring"
    AI_POWERED_THREAT_ANALYSIS = "ai_powered_threat_analysis"
    ASSET_AWARE_VULNERABILITY_ASSESSMENT = "asset_aware_vulnerability_assessment"
    COMPLIANCE_FRAMEWORK_INTEGRATION = "compliance_framework_integration"
    ARCP_INTEGRATION = "arcp_integration"

class ComplianceFramework(str, Enum):
    """Supported compliance frameworks"""
    PCI_DSS = "pci_dss"
    HIPAA = "hipaa"
    SOX = "sox"
    GDPR = "gdpr"
    ISO27001 = "iso27001"
    NIST = "nist"

class AgentRegistration(BaseModel):
    """Agent registration for ARCP v2.0.0"""
    agent_id: str = Field(..., description="Unique agent identifier")
    agent_type: str = Field("security", description="Agent type")
    name: str = Field("VulnIntel Agent", description="Human-readable name")
    version: str = Field("2.0.0", description="Agent version")
    
    # REQUIRED fields for ARCP compatibility
    endpoint: str = Field(..., description="Agent API endpoint")
    context_brief: str = Field(
        "Provides comprehensive vulnerability intelligence through continuous CVE monitoring, asset-specific risk assessment, threat trend analysis, and compliance-focused security insights",
        description="Brief context description"
    )
    ai_context: str = Field(
        "VulnIntel monitors CVEs, maps vulnerability intelligence to user assets, and produces risk-ranked security alerts with remediation context.",
        description="Detailed AI-oriented context for orchestration systems"
    )
    owner: str = Field("AegisMesh System", description="Agent owner")
    public_key: str = Field(
        "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlJQklqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FROEFNSUlCQ2dLQ0FRRUF4cVpEaGZPQmZWUHJOVEY4ZUNuCi9uK1hzSDBNeUYxSlFMRGZxN3Z6aDZNV2U1cGlNb0FoS0lRTGJ6Y2pBVE1KU0s5emxqWWZsWVFrQVJOTW92CmNNYUFKSnZHcjA3VzBVRDhBWTVUTGhQVGJEYlFjM1lCRXFIVkpHMmZNUTJhY0Z6TVpDN2dLS0dsV2hDClExOTZBV1VFdjB1NFArWGNoZS9qSVRHVThqOXQrNlJkVlRLb0VYK1RPMkxNa2RNbnZPZ0thNGZ0RHJjCm5OdUhGS2pEYjhNR0ZvV0djMjE4UUJ3Y2JDNDFGTU90Z0FBQ0FRRUFCUTE9Ci0tLS0tRU5EIFBVQkxJQyBLRVktLS0tLQ==",
        description="Public key for authentication"
    )
    communication_mode: str = Field("remote", description="Communication mode")
    metadata: Dict[str, Any] = Field(
        default_factory=lambda: {
            "category": "security",
            "primary_function": "vulnerability_intelligence",
            "data_sources": ["cve_databases", "threat_feeds", "nvd"],
            "monitoring_capabilities": ["real_time_cve", "asset_analysis", "risk_scoring"],
            "supported_standards": ["cvss", "cwe", "capec"],
            "environment": "containerized",
            "deployment_type": "microservice"
        },
        description="Agent metadata"
    )
    
    # Authentication
    api_key: Optional[str] = Field(None, description="API key for authentication")
    
    # Service information
    health_endpoint: str = Field(..., description="Health check endpoint")
    metrics_endpoint: str = Field(..., description="Metrics endpoint")
    
    # Capabilities - use enum for type safety, will be converted to strings during registration
    capabilities: List[AgentCapability] = Field(
        default_factory=lambda: [
            AgentCapability.CVE_MONITORING,
            AgentCapability.VULN_ASSESSMENT,
            AgentCapability.THREAT_INTELLIGENCE,
            AgentCapability.ASSET_ANALYSIS,
            AgentCapability.ALERT_MANAGEMENT,
            AgentCapability.COMPLIANCE_MONITORING,
            AgentCapability.RISK_SCORING,
            AgentCapability.TREND_ANALYSIS,
        ],
        description="Agent capabilities"
    )
    
    # Explicit feature list – this was previously missing which meant the
    # `features` keyword argument passed during registration was being ignored
    # by Pydantic and therefore stripped from the JSON sent to ARCP.  By adding
    # this field the agent will now correctly advertise its supported
    # functionality (e.g. "real_time_monitoring") which the desktop client
    # expects when rendering the AgentInfoDialog.
    features: List[AgentFeature] = Field(
        default_factory=lambda: [
            AgentFeature.REAL_TIME_MONITORING,
            AgentFeature.AI_POWERED_THREAT_ANALYSIS,
            AgentFeature.ASSET_AWARE_VULNERABILITY_ASSESSMENT,
            AgentFeature.COMPLIANCE_FRAMEWORK_INTEGRATION,
            AgentFeature.ARCP_INTEGRATION,
        ],
        description="Agent feature flags"
    )
    
    # Metadata
    description: str = Field(
        "Advanced vulnerability intelligence agent with real-time CVE monitoring, asset-aware threat assessment, and compliance tracking",
        description="Detailed agent description"
    )
    
    # Technical specifications
    supported_protocols: List[str] = Field(
        default=["HTTP", "HTTPS", "WebSocket"],
        description="Supported communication protocols"
    )
    data_formats: List[str] = Field(
        default=["JSON", "XML", "CSV"],
        description="Supported data formats"
    )
    
    # Requirements and constraints
    requirements: AgentRequirements = Field(
        default_factory=lambda: AgentRequirements(
            system_requirements=[
                "Python 3.8 or higher",
                "Internet connection for CVE data updates",
                "Operating System: Windows 10/11, Linux (Ubuntu 18.04+), macOS 10.15+"
            ],
            permissions=[
                "Network access",
                "File system access",
                "Database write permissions"
            ],
            dependencies=[
                "requests>=2.28.0",
                "sqlite3",
                "asyncio",
                "httpx"
            ],
            minimum_system_version="3.11.0",
            minimum_memory_mb=512,
            minimum_disk_space_mb=100,
            requires_internet=True,
            network_ports=["80", "443"],
            required_fields=[
                RequiredConfigField(
                    name="assets",
                    label="Assets",
                    type="array",
                    description="List of assets to monitor.",
                    validation="At least one asset required",
                    example=[{"name": "nginx", "vendor": "nginx", "technologies": ["nginx", "openssl"]}]
                ),
            ],
            optional_fields=[
                OptionalConfigField(
                    name="severity_threshold",
                    label="Severity Threshold",
                    type="select",
                    description="Minimum CVE severity to alert on. Alerts below this level are silently dropped.",
                    default_value="medium",
                    options=["low", "medium", "high", "critical"],
                    category="Monitoring"
                ),
                OptionalConfigField(
                    name="custom_keywords",
                    label="Custom Keywords",
                    type="array",
                    description="Fallback matching layer: if a CVE does not match any asset through the normal pipeline, the agent checks whether any of these keywords appear in the CVE description, ID, or vendor/product names.",
                    example=["log4j", "remote code execution", "spring4shell"],
                    category="Advanced"
                ),
                OptionalConfigField(
                    name="risk_tolerance",
                    label="Risk Tolerance",
                    type="select",
                    description="Adjusts the risk_score on every alert via a multiplier. low=×1.3 (amplify), medium=×1.0 (neutral), high=×0.7 (dampen). Does not filter alerts.",
                    default_value="medium",
                    options=["low", "medium", "high"],
                    category="Advanced"
                ),
            ]
        )
    )
    
    # Performance characteristics
    max_concurrent_users: int = Field(100, description="Maximum concurrent users")
    avg_response_time_ms: float = Field(500.0, description="Average response time")
    availability_sla: float = Field(0.99, description="Availability SLA")
    
    # Security and compliance
    security_features: List[str] = Field(
        default=["JWT_AUTH", "HTTPS", "RATE_LIMITING", "INPUT_VALIDATION"],
        description="Security features implemented"
    )
    compliance_frameworks: List[ComplianceFramework] = Field(
        default=[ComplianceFramework.PCI_DSS, ComplianceFramework.HIPAA, ComplianceFramework.GDPR],
        description="Supported compliance frameworks"
    )
    
    # Operational metadata
    contact_info: Dict[str, str] = Field(
        default={"email": "security@aegismesh.com", "team": "VulnIntel"},
        description="Contact information"
    )
    documentation_url: str = Field(
        "https://docs.aegismesh.com/agents/vulnintel",
        description="Documentation URL"
    )
    
    # Registration metadata
    registered_at: datetime = Field(default_factory=datetime.now)
    registration_source: str = Field("agent_startup", description="Registration source")

class UserRegistration(BaseModel):
    """
    User registration — only fields the agent actually acts on.

    Required:
        user_id        — primary key for all stored records
        assets         — drives the entire CVE-matching pipeline
        user_endpoint  — where the agent POSTs alerts

    Optional (all have safe defaults):
        severity_threshold — minimum CVE severity to alert on (default: medium)
        custom_keywords    — fallback keyword matching beyond asset names
        risk_tolerance     — shifts the computed risk_score multiplier
    """
    user_id: str = Field(..., description="Unique user identifier")
    user_endpoint: Optional[str] = Field(None, description="Base URL of the client that receives alert POSTs")

    # Core: drives the entire CVE-matching pipeline
    assets: List[Union[Dict[str, Any], str]] = Field(..., description="Assets to monitor")

    # Optional — all have behavioural effects but safe defaults
    severity_threshold: str = Field("medium", description="Minimum CVE severity to alert on")
    custom_keywords: List[str] = Field(
        default_factory=list,
        description="Fallback keyword matching for CVEs not matched by asset analysis"
    )
    risk_tolerance: str = Field("medium", description="Risk score multiplier: low=×1.3, medium=×1.0, high=×0.7")

    # Metadata
    registration_date: datetime = Field(default_factory=datetime.now)
    last_updated: datetime = Field(default_factory=datetime.now)

class UserProfile(BaseModel):
    """Comprehensive user profile with analytics"""
    user_id: str = Field(..., description="User identifier")
    registration: UserRegistration = Field(..., description="Registration data")
    
    # Usage statistics
    total_alerts_received: int = Field(default=0)
    alerts_by_severity: Dict[str, int] = Field(default_factory=dict)
    last_activity: Optional[datetime] = Field(None)
    
    # Preferences learned from behavior
    preferred_alert_times: List[str] = Field(default_factory=list)
    frequently_affected_assets: List[str] = Field(default_factory=list)
    response_patterns: Dict[str, Any] = Field(default_factory=dict)
    
    # Performance metrics
    avg_response_time: Optional[float] = Field(None)
    alert_acknowledgment_rate: float = Field(default=0.0)
    false_positive_rate: float = Field(default=0.0)
    
    # Status and health
    is_active: bool = Field(default=True)
    subscription_status: str = Field(default="active")
    last_scan_date: Optional[datetime] = Field(None)
    
    # Configuration
    current_config_version: str = Field(default="1.0")
    custom_rules: List[Dict[str, Any]] = Field(default_factory=list)
    
    created_at: datetime = Field(default_factory=datetime.now)
    updated_at: datetime = Field(default_factory=datetime.now)

class RegistrationResponse(BaseModel):
    """Response for registration requests"""
    status: str = Field(..., description="Registration status")
    message: str = Field(..., description="Status message")
    user_id: Optional[str] = Field(None, description="User ID if successful")
    agent_token: Optional[str] = Field(None, description="Agent access token")
    
    # Registration details
    capabilities_enabled: List[str] = Field(default_factory=list)
    monitoring_started: bool = Field(default=False)
    assets_count: int = Field(default=0)
    
    # Next steps
    recommended_actions: List[str] = Field(default_factory=list)
    configuration_url: Optional[str] = Field(None)
    
    # Metadata
    registration_id: str = Field(..., description="Registration transaction ID")
    timestamp: datetime = Field(default_factory=datetime.now) 

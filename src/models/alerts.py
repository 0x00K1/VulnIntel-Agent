"""Alert models for comprehensive notification system"""

from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field
from enum import Enum

class AlertSeverity(str, Enum):
    """Alert severity levels"""
    UNKNOWN = "unknown"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class AlertStatus(str, Enum):
    """Alert status tracking"""
    PENDING = "pending"
    SENT = "sent"
    DELIVERED = "delivered"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    SUPPRESSED = "suppressed"
    FAILED = "failed"

class AlertChannel(str, Enum):
    """Available alert channels"""
    API = "api"
    EMAIL = "email"
    SMS = "sms"
    WEBHOOK = "webhook"
    SLACK = "slack"
    TEAMS = "teams"
    PUSH_NOTIFICATION = "push_notification"

class AlertCategory(str, Enum):
    """Alert categories"""
    NEW_VULNERABILITY = "new_vulnerability"
    CRITICAL_UPDATE = "critical_update"
    EXPLOIT_DETECTED = "exploit_detected"
    COMPLIANCE_RISK = "compliance_risk"
    ASSET_AT_RISK = "asset_at_risk"
    PATCH_AVAILABLE = "patch_available"
    TREND_ALERT = "trend_alert"
    SYSTEM_HEALTH = "system_health"

class AlertPriority(str, Enum):
    """Alert priority levels"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    URGENT = "urgent"

class Alert(BaseModel):
    """Comprehensive alert model"""
    alert_id: str = Field(..., description="Unique alert identifier")
    user_id: str = Field(..., description="Target user identifier")
    user_endpoint: Optional[str] = Field(None, description="User endpoint for alert delivery")
    
    # Alert classification
    category: AlertCategory = Field(..., description="Alert category")
    severity: AlertSeverity = Field(..., description="Alert severity")
    priority: AlertPriority = Field(..., description="Alert priority")
    
    # Content
    title: str = Field(..., description="Alert title")
    description: str = Field(..., description="Detailed alert description")
    summary: str = Field(..., description="Brief alert summary")
    
    # Vulnerability information
    cve_id: Optional[str] = Field(None, description="Related CVE identifier")
    cvss_score: Optional[float] = Field(None, description="CVSS score")
    affected_assets: List[str] = Field(default_factory=list, description="Affected asset identifiers")
    
    # Impact assessment
    business_impact: str = Field(..., description="Business impact assessment")
    technical_impact: str = Field(..., description="Technical impact assessment")
    risk_score: float = Field(..., description="Calculated risk score")
    
    # Recommendations
    immediate_actions: List[str] = Field(default_factory=list, description="Immediate action recommendations")
    remediation_steps: List[str] = Field(default_factory=list, description="Remediation steps")
    workarounds: List[str] = Field(default_factory=list, description="Available workarounds")
    
    # Context and metadata
    context_data: Dict[str, Any] = Field(default_factory=dict, description="Additional context data")
    threat_intelligence: Optional[Dict[str, Any]] = Field(None, description="Related threat intelligence")
    compliance_implications: List[str] = Field(default_factory=list, description="Compliance implications")
    
    # References
    external_references: List[Dict[str, str]] = Field(default_factory=list, description="External references")
    internal_ticket_id: Optional[str] = Field(None, description="Internal tracking ticket ID")
    
    # Timing
    created_at: datetime = Field(default_factory=datetime.now)
    published_date: Optional[datetime] = Field(None, description="Vulnerability publication date")
    expiry_date: Optional[datetime] = Field(None, description="Alert expiry date")
    
    # Status tracking
    status: AlertStatus = Field(default=AlertStatus.PENDING)
    delivery_attempts: int = Field(default=0)
    last_delivery_attempt: Optional[datetime] = Field(None)
    
    # User interaction
    acknowledged_at: Optional[datetime] = Field(None)
    acknowledged_by: Optional[str] = Field(None)
    resolved_at: Optional[datetime] = Field(None)
    user_feedback: Optional[Dict[str, Any]] = Field(None)
    
    # Delivery configuration
    preferred_channels: List[AlertChannel] = Field(default=[AlertChannel.API])
    delivery_schedule: Optional[Dict[str, Any]] = Field(None, description="Delivery schedule preferences")
    
    # Analytics
    view_count: int = Field(default=0)
    interaction_count: int = Field(default=0)
    effectiveness_score: Optional[float] = Field(None)

"""Analytics models for VulnIntel Agent performance monitoring"""

from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field
from enum import Enum

class TimeRange(str, Enum):
    """Time ranges for analytics"""
    HOUR = "1h"
    DAY = "1d"
    WEEK = "1w"
    MONTH = "1m"
    QUARTER = "3m"
    YEAR = "1y"

class PerformanceMetrics(BaseModel):
    """Comprehensive performance metrics"""
    metric_id: str = Field(..., description="Unique metric identifier")
    agent_id: str = Field(..., description="Agent identifier")
    
    # Time range
    time_period: TimeRange = Field(..., description="Time period for metrics")
    start_time: datetime = Field(..., description="Metric period start")
    end_time: datetime = Field(..., description="Metric period end")
    
    # Core performance metrics
    total_requests: int = Field(default=0, description="Total API requests")
    successful_requests: int = Field(default=0, description="Successful requests")
    failed_requests: int = Field(default=0, description="Failed requests")
    avg_response_time_ms: float = Field(default=0.0, description="Average response time")
    
    # Success rates
    overall_success_rate: float = Field(default=0.0, description="Overall success rate")
    cve_fetch_success_rate: float = Field(default=0.0, description="CVE fetch success rate")
    alert_delivery_success_rate: float = Field(default=0.0, description="Alert delivery success rate")
    
    # Throughput metrics
    requests_per_second: float = Field(default=0.0, description="Requests per second")
    cves_processed_per_hour: float = Field(default=0.0, description="CVEs processed per hour")
    alerts_sent_per_hour: float = Field(default=0.0, description="Alerts sent per hour")
    
    # Resource utilization
    cpu_usage_avg: float = Field(default=0.0, description="Average CPU usage")
    memory_usage_avg: float = Field(default=0.0, description="Average memory usage")
    disk_usage_avg: float = Field(default=0.0, description="Average disk usage")
    
    # Error metrics
    error_rate: float = Field(default=0.0, description="Error rate percentage")
    timeout_rate: float = Field(default=0.0, description="Timeout rate percentage")
    retry_rate: float = Field(default=0.0, description="Retry rate percentage")
    
    # Quality metrics
    false_positive_rate: float = Field(default=0.0, description="False positive rate")
    false_negative_rate: float = Field(default=0.0, description="False negative rate")
    accuracy_score: float = Field(default=0.0, description="Overall accuracy score")
    
    # User satisfaction
    user_satisfaction_avg: float = Field(default=0.0, description="Average user satisfaction")
    alert_acknowledgment_rate: float = Field(default=0.0, description="Alert acknowledgment rate")
    
    # Metadata
    collected_at: datetime = Field(default_factory=datetime.now)
    sample_size: int = Field(default=0, description="Number of samples")
    confidence_interval: float = Field(default=0.95, description="Confidence interval")

class UserAnalytics(BaseModel):
    """Comprehensive user analytics and behavior"""
    user_id: str = Field(..., description="User identifier")
    analysis_period: TimeRange = Field(..., description="Analysis time period")
    
    # Usage patterns
    total_registrations: int = Field(default=0, description="Total user registrations")
    active_users: int = Field(default=0, description="Active users in period")
    avg_session_duration: float = Field(default=0.0, description="Average session duration")
    
    # Alert patterns
    total_alerts_sent: int = Field(default=0, description="Total alerts sent")
    alerts_by_severity: Dict[str, int] = Field(default_factory=dict, description="Alerts by severity")
    avg_alerts_per_user: float = Field(default=0.0, description="Average alerts per user")
    
    # Response patterns
    alert_response_time_avg: float = Field(default=0.0, description="Average alert response time")
    acknowledgment_rate: float = Field(default=0.0, description="Alert acknowledgment rate")
    action_taken_rate: float = Field(default=0.0, description="Rate of action taken on alerts")
    
    # Asset monitoring
    total_assets_monitored: int = Field(default=0, description="Total assets being monitored")
    assets_per_user_avg: float = Field(default=0.0, description="Average assets per user")
    most_monitored_asset_types: List[str] = Field(default_factory=list, description="Most monitored asset types")
    
    # Vulnerability discovery
    vulns_discovered: int = Field(default=0, description="Vulnerabilities discovered")
    vulns_by_severity: Dict[str, int] = Field(default_factory=dict, description="Vulnerabilities by severity")
    time_to_discovery_avg: float = Field(default=0.0, description="Average time to vulnerability discovery")
    
    # User behavior insights
    peak_activity_hours: List[int] = Field(default_factory=list, description="Peak activity hours")
    preferred_alert_channels: List[str] = Field(default_factory=list, description="Preferred alert channels")
    common_asset_keywords: List[str] = Field(default_factory=list, description="Common asset keywords")
    
    # Engagement metrics
    feature_usage: Dict[str, int] = Field(default_factory=dict, description="Feature usage statistics")
    api_endpoint_usage: Dict[str, int] = Field(default_factory=dict, description="API endpoint usage")
    
    # Satisfaction and feedback
    satisfaction_scores: List[float] = Field(default_factory=list, description="User satisfaction scores")
    feedback_sentiment: Optional[str] = Field(None, description="Overall feedback sentiment")
    
    # Trends
    usage_trend: str = Field(default="stable", description="Usage trend: increasing/decreasing/stable")
    engagement_score: float = Field(default=0.0, description="User engagement score")
    churn_risk_score: float = Field(default=0.0, description="Churn risk prediction")
    
    last_updated: datetime = Field(default_factory=datetime.now)

class VulnerabilityTrends(BaseModel):
    """Vulnerability trend analysis"""
    trend_id: str = Field(..., description="Trend analysis identifier")
    analysis_period: TimeRange = Field(..., description="Analysis time period")
    
    # Discovery trends
    new_cves_per_day: List[float] = Field(default_factory=list, description="New CVEs discovered per day")
    severity_distribution_trend: Dict[str, List[int]] = Field(default_factory=dict, description="Severity distribution over time")
    
    # Vendor/product trends
    top_affected_vendors: List[Dict[str, Any]] = Field(default_factory=list, description="Most affected vendors")
    top_affected_products: List[Dict[str, Any]] = Field(default_factory=list, description="Most affected products")
    emerging_vulnerabilities: List[Dict[str, Any]] = Field(default_factory=list, description="Emerging vulnerability types")
    
    # Exploitation trends
    exploit_development_timeline: Dict[str, float] = Field(default_factory=dict, description="Average exploit development time")
    in_the_wild_exploitation: List[str] = Field(default_factory=list, description="CVEs with in-the-wild exploitation")
    
    # Industry impact
    industry_impact_analysis: Dict[str, Dict[str, Any]] = Field(default_factory=dict, description="Impact by industry")
    compliance_impact_trends: Dict[str, List[int]] = Field(default_factory=dict, description="Compliance impact trends")
    
    # Predictive analysis
    vulnerability_forecast: Dict[str, Any] = Field(default_factory=dict, description="Vulnerability forecast")
    risk_level_predictions: Dict[str, float] = Field(default_factory=dict, description="Risk level predictions")
    
    # Remediation trends
    patch_availability_timeline: Dict[str, float] = Field(default_factory=dict, description="Average patch availability time")
    remediation_success_rates: Dict[str, float] = Field(default_factory=dict, description="Remediation success rates")
    
    # Alert effectiveness
    alert_accuracy_trends: List[float] = Field(default_factory=list, description="Alert accuracy over time")
    false_positive_trends: List[float] = Field(default_factory=list, description="False positive rate trends")
    
    # Insights and recommendations
    key_insights: List[str] = Field(default_factory=list, description="Key insights from analysis")
    strategic_recommendations: List[str] = Field(default_factory=list, description="Strategic recommendations")
    tactical_recommendations: List[str] = Field(default_factory=list, description="Tactical recommendations")
    
    generated_at: datetime = Field(default_factory=datetime.now)

class SystemHealthMetrics(BaseModel):
    """System health and operational metrics"""
    health_id: str = Field(..., description="Health check identifier")
    timestamp: datetime = Field(default_factory=datetime.now)
    
    # Overall health
    overall_status: str = Field(..., description="Overall system status")
    health_score: float = Field(..., description="Health score (0.0-1.0)")
    
    # Service health
    api_health: Dict[str, Any] = Field(default_factory=dict, description="API health status")
    database_health: Dict[str, Any] = Field(default_factory=dict, description="Database health status")
    external_api_health: Dict[str, Any] = Field(default_factory=dict, description="External API health")
    
    # Performance indicators
    response_times: Dict[str, float] = Field(default_factory=dict, description="Response times by endpoint")
    error_rates: Dict[str, float] = Field(default_factory=dict, description="Error rates by component")
    throughput_metrics: Dict[str, float] = Field(default_factory=dict, description="Throughput metrics")
    
    # Resource utilization
    cpu_utilization: float = Field(default=0.0, description="CPU utilization percentage")
    memory_utilization: float = Field(default=0.0, description="Memory utilization percentage")
    disk_utilization: float = Field(default=0.0, description="Disk utilization percentage")
    network_utilization: float = Field(default=0.0, description="Network utilization percentage")
    
    # Data processing health
    cve_feed_status: str = Field(..., description="CVE feed processing status")
    last_cve_update: Optional[datetime] = Field(None, description="Last CVE update timestamp")
    cve_backlog_size: int = Field(default=0, description="CVE processing backlog size")
    
    # Alert system health
    alert_queue_size: int = Field(default=0, description="Alert queue size")
    alert_delivery_rate: float = Field(default=0.0, description="Alert delivery success rate")
    notification_delays: Dict[str, float] = Field(default_factory=dict, description="Notification delays")
    
    # External dependencies
    nvd_api_status: str = Field(..., description="NVD API status")
    mitre_api_status: str = Field(..., description="MITRE API status")
    arcp_connectivity: str = Field(..., description="ARCP service connectivity status")
    
    # Capacity metrics
    max_concurrent_users_supported: int = Field(default=0, description="Max concurrent users supported")
    current_user_load: int = Field(default=0, description="Current user load")
    capacity_utilization: float = Field(default=0.0, description="Capacity utilization percentage")
    
    # Quality metrics
    data_quality_score: float = Field(default=0.0, description="Data quality score")
    accuracy_metrics: Dict[str, float] = Field(default_factory=dict, description="Accuracy metrics")
    
    # Alerts and issues
    active_alerts: List[Dict[str, Any]] = Field(default_factory=list, description="Active system alerts")
    recent_incidents: List[Dict[str, Any]] = Field(default_factory=list, description="Recent incidents")
    maintenance_windows: List[Dict[str, Any]] = Field(default_factory=list, description="Scheduled maintenance")
    
    # Recommendations
    optimization_opportunities: List[str] = Field(default_factory=list, description="Optimization opportunities")
    capacity_recommendations: List[str] = Field(default_factory=list, description="Capacity recommendations")
    performance_recommendations: List[str] = Field(default_factory=list, description="Performance recommendations")
